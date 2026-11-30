package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"myproxifier/internal/config"
	"myproxifier/internal/dns"
	"myproxifier/internal/interceptor"
	"myproxifier/internal/monitor"
	"myproxifier/internal/proxy"
	"myproxifier/internal/rules"
	"myproxifier/internal/tunnel"
	"myproxifier/internal/v2ray"
)

// Handler routes intercepted TCP and UDP connections through rules, proxies, SSH tunnels, V2Ray, or direct NIC.
type Handler struct {
	mu           sync.RWMutex
	cfg          config.Profile
	ruleEngine   *rules.Engine
	directDialer *proxy.DirectDialer
	tunnelMgr    *tunnel.Manager
	v2rayMgr     *v2ray.Manager
	dnsCache     *dns.Cache
	fakeIPs      *dns.FakeIPPool
	hub          *monitor.Hub
	proxyMap     map[string]config.ProxyConfig
	selfPID      uint32
}

// NewHandler creates a transparent traffic relay handler.
func NewHandler(
	cfg config.Profile,
	ruleEngine *rules.Engine,
	directDialer *proxy.DirectDialer,
	tunnelMgr *tunnel.Manager,
	v2rayMgr *v2ray.Manager,
	dnsCache *dns.Cache,
	fakeIPs *dns.FakeIPPool,
	hub *monitor.Hub,
) *Handler {
	h := &Handler{
		cfg:          cfg,
		ruleEngine:   ruleEngine,
		directDialer: directDialer,
		tunnelMgr:    tunnelMgr,
		v2rayMgr:     v2rayMgr,
		dnsCache:     dnsCache,
		fakeIPs:      fakeIPs,
		hub:          hub,
		proxyMap:     make(map[string]config.ProxyConfig),
		selfPID:      uint32(os.Getpid()),
	}
	h.UpdateProfile(cfg)
	return h
}

// UpdateProfile refreshes the handler's proxy map and general flags.
func (h *Handler) UpdateProfile(cfg config.Profile) {
	pm := make(map[string]config.ProxyConfig, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		pm[p.ID] = p
	}
	h.mu.Lock()
	h.cfg = cfg
	h.proxyMap = pm
	h.mu.Unlock()
}

// HandleTCP processes a single intercepted TCP connection from Wintun/gVisor.
func (h *Handler) HandleTCP(parentCtx context.Context, clientConn net.Conn, meta interceptor.ConnMeta) {
	defer clientConn.Close()

	h.mu.RLock()
	general := h.cfg.General
	h.mu.RUnlock()

	dstIPStr := meta.DstIP.String()
	dstHost := meta.DstHost
	isFakeIP := false

	// 1. Resolve FakeIP or DNS reverse cache
	if h.fakeIPs != nil {
		if domain, ok := h.fakeIPs.Lookup(meta.DstIP); ok {
			dstHost = domain
			isFakeIP = true
		}
	}
	if dstHost == "" && h.dnsCache != nil {
		dstHost = h.dnsCache.Lookup(dstIPStr)
	}

	// 2. Optionally peek initial payload for TLS SNI / HTTP Host when domain is still unknown.
	// Skip server-speaks-first protocols (SSH 22, MySQL 3306, Postgres 5432, Redis 6379, etc.)
	// so interactive terminal & database handshakes connect immediately with 0ms peek latency.
	wrappedConn := clientConn
	if dstHost == "" && !isServerSpeaksFirstPort(meta.DstPort) && (general.DNSSniff || h.ruleEngine.HasDomainRules()) {
		buf := make([]byte, 2048)
		_ = clientConn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
		n, _ := clientConn.Read(buf)
		_ = clientConn.SetReadDeadline(time.Time{})
		if n > 0 {
			peeked := buf[:n]
			if sni := dns.SniffTLSClientHelloSNI(peeked); sni != "" {
				dstHost = sni
			} else if httpHost := dns.SniffHTTPHost(peeked); httpHost != "" {
				dstHost = httpHost
			}
			wrappedConn = &peekedConn{Conn: clientConn, buf: peeked}
		}
	}

	// 3. Hard anti-loop bypass for our own process, managed xray.exe, and active V2Ray server IP
	var match rules.MatchResult
	if h.isBypassedCore(meta, dstIPStr) {
		match = rules.MatchResult{
			RuleID:   "internal-bypass",
			RuleName: "System Bypass (防环路)",
			Action:   config.ActionDirect,
		}
	} else {
		match = h.ruleEngine.Match(rules.Query{
			ProcessName: meta.ProcessName,
			ProcessPath: meta.ProcessPath,
			DstHost:     dstHost,
			DstIP:       dstIPStr,
			DstPort:     meta.DstPort,
		})
	}

	// Determine target display name and dial target
	displayDst := dstIPStr
	if dstHost != "" {
		displayDst = dstHost
	}
	dialHost := dstIPStr
	if dstHost != "" && (match.Action == config.ActionProxy || match.Action == config.ActionTunnel || match.Action == config.ActionV2Ray || isFakeIP) {
		dialHost = dstHost
	}
	targetAddr := net.JoinHostPort(dialHost, strconv.Itoa(int(meta.DstPort)))

	targetName := h.resolveTargetName(match.Action, match.TargetID)

	// 4. Handle BLOCK immediately
	if match.Action == config.ActionBlock {
		h.hub.StartConnection(monitor.ConnectionInfo{
			PID:         meta.PID,
			ProcessName: meta.ProcessName,
			ProcessPath: meta.ProcessPath,
			Protocol:    "TCP",
			SrcAddr:     net.JoinHostPort(meta.SrcIP.String(), strconv.Itoa(int(meta.SrcPort))),
			DstIP:       dstIPStr,
			DstHost:     dstHost,
			DstPort:     meta.DstPort,
			RuleName:    match.RuleName,
			Action:      match.Action,
			TargetName:  "Block",
			State:       "blocked",
		}, nil)
		h.hub.Log("warn", "connection", "[BLOCK] %s (PID %d) -> %s:%d (规则: %s)",
			meta.ProcessName, meta.PID, displayDst, meta.DstPort, match.RuleName)
		return
	}

	// 5. Register active connection
	connCtx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	var upstreamConn net.Conn
	var closeOnce sync.Once
	killFn := func() {
		closeOnce.Do(func() {
			cancel()
			_ = wrappedConn.Close()
			if upstreamConn != nil {
				_ = upstreamConn.Close()
			}
		})
	}

	connID := h.hub.StartConnection(monitor.ConnectionInfo{
		PID:         meta.PID,
		ProcessName: meta.ProcessName,
		ProcessPath: meta.ProcessPath,
		Protocol:    "TCP",
		SrcAddr:     net.JoinHostPort(meta.SrcIP.String(), strconv.Itoa(int(meta.SrcPort))),
		DstIP:       dstIPStr,
		DstHost:     dstHost,
		DstPort:     meta.DstPort,
		RuleName:    match.RuleName,
		Action:      match.Action,
		TargetName:  targetName,
		State:       "active",
	}, killFn)

	// 6. Dial upstream
	dialCtx, dialCancel := context.WithTimeout(connCtx, 15*time.Second)
	var err error
	upstreamConn, err = h.dialUpstream(dialCtx, match, targetAddr)
	dialCancel()
	if err != nil {
		h.hub.FinishConnection(connID, "error", err.Error())
		h.hub.Log("error", "connection", "[%s] %s -> %s:%d via %s 失败: %v",
			match.Action, meta.ProcessName, displayDst, meta.DstPort, targetName, err)
		return
	}
	defer upstreamConn.Close()

	h.hub.Log("info", "connection", "[%s] %s (PID %d) -> %s:%d via %s (规则: %s)",
		match.Action, meta.ProcessName, meta.PID, displayDst, meta.DstPort, targetName, match.RuleName)

	// 7. Bidirectional relay with live byte counting
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		h.copyWithStats(connID, upstreamConn, wrappedConn, true)
		if cw, ok := upstreamConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		h.copyWithStats(connID, wrappedConn, upstreamConn, false)
		if cw, ok := wrappedConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()

	h.hub.FinishConnection(connID, "closed", "")
}

// HandleUDP handles intercepted UDP sessions (DNS interception/FakeIP + direct UDP relay).
func (h *Handler) HandleUDP(parentCtx context.Context, clientConn net.Conn, meta interceptor.ConnMeta) {
	defer clientConn.Close()

	// Dedicated path for DNS (UDP/53)
	if meta.DstPort == 53 {
		h.handleDNSUDP(parentCtx, clientConn, meta)
		return
	}

	dstIPStr := meta.DstIP.String()
	dstHost := ""
	if h.dnsCache != nil {
		dstHost = h.dnsCache.Lookup(dstIPStr)
	}
	if !h.isBypassedCore(meta, dstIPStr) {
		match := h.ruleEngine.Match(rules.Query{
			ProcessName: meta.ProcessName,
			ProcessPath: meta.ProcessPath,
			DstHost:     dstHost,
			DstIP:       dstIPStr,
			DstPort:     meta.DstPort,
		})
		if match.Action == config.ActionBlock {
			h.hub.StartConnection(monitor.ConnectionInfo{
				PID:         meta.PID,
				ProcessName: meta.ProcessName,
				ProcessPath: meta.ProcessPath,
				Protocol:    "UDP",
				SrcAddr:     net.JoinHostPort(meta.SrcIP.String(), strconv.Itoa(int(meta.SrcPort))),
				DstIP:       dstIPStr,
				DstHost:     dstHost,
				DstPort:     meta.DstPort,
				RuleName:    match.RuleName,
				Action:      config.ActionBlock,
				TargetName:  "Block",
				State:       "blocked",
			}, nil)
			return
		}
		// Drop QUIC (UDP/443) for proxied/V2Ray/tunneled traffic so Chrome/Edge immediately
		// fall back to TCP/443 over V2Ray/Proxy instead of hanging on blocked UDP/443.
		if meta.DstPort == 443 && (match.Action == config.ActionV2Ray || match.Action == config.ActionProxy || match.Action == config.ActionTunnel) {
			return
		}
	}

	// Forward non-DNS UDP directly via physical NIC (SSH tunnels only carry TCP)
	targetAddr := net.JoinHostPort(dstIPStr, strconv.Itoa(int(meta.DstPort)))
	dialCtx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
	up, err := h.directDialer.DialContext(dialCtx, "udp4", targetAddr)
	cancel()
	if err != nil {
		return
	}
	defer up.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, err := clientConn.Read(buf)
			if n > 0 {
				if wn, werr := up.Write(buf[:n]); werr == nil {
					h.hub.AddGlobalTraffic(int64(wn), 0)
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			_ = up.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, err := up.Read(buf)
			if n > 0 {
				if wn, werr := clientConn.Write(buf[:n]); werr == nil {
					h.hub.AddGlobalTraffic(0, int64(wn))
				}
			}
			if err != nil {
				return
			}
		}
	}()
	wg.Wait()
}

func (h *Handler) handleDNSUDP(parentCtx context.Context, clientConn net.Conn, meta interceptor.ConnMeta) {
	buf := make([]byte, 2048)
	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := clientConn.Read(buf)
	if err != nil || n == 0 {
		return
	}
	queryPkt := buf[:n]

	h.mu.RLock()
	general := h.cfg.General
	h.mu.RUnlock()

	var customUpstream string
	if qInfo, ok := dns.ParseDNSQuery(queryPkt); ok {
		// 1. Custom Hosts override (A query)
		if qInfo.QType == 1 && qInfo.Domain != "" && general.CustomHosts != "" {
			if customIP := dns.LookupCustomHost(general.CustomHosts, qInfo.Domain); customIP != nil {
				if resp := dns.BuildFakeDNSResponse(queryPkt, qInfo, customIP); len(resp) > 0 {
					if h.dnsCache != nil {
						h.dnsCache.Put(customIP.String(), qInfo.Domain, 10*time.Minute)
					}
					_, _ = clientConn.Write(resp)
					return
				}
			}
		}

		// 2. FakeIP mode: synthesize A response for domains routed via proxy/tunnel
		if general.FakeIPEnabled && h.fakeIPs != nil && qInfo.QType == 1 && qInfo.Domain != "" {
			match := h.ruleEngine.Match(rules.Query{
				ProcessName: meta.ProcessName,
				ProcessPath: meta.ProcessPath,
				DstHost:     qInfo.Domain,
				DstPort:     443,
			})
			if match.Action == config.ActionProxy || match.Action == config.ActionTunnel || match.Action == config.ActionV2Ray {
				fakeIP := h.fakeIPs.Allocate(qInfo.Domain)
				if resp := dns.BuildFakeDNSResponse(queryPkt, qInfo, fakeIP); len(resp) > 0 {
					_, _ = clientConn.Write(resp)
					return
				}
			}
		}

		// 3. Domain-specific split DNS (e.g. *.corp.internal -> 10.0.0.53:53)
		if qInfo.Domain != "" && general.DomainDNS != "" {
			customUpstream = dns.MatchDomainDNS(general.DomainDNS, qInfo.Domain)
		}
	}

	// 4. Encrypted DoH upstream (when no private domain DNS matched)
	if customUpstream == "" && general.DoHEnabled && strings.TrimSpace(general.DoHURL) != "" {
		dohCtx, cancel := context.WithTimeout(parentCtx, 4*time.Second)
		respWire, err := dns.QueryDoH(dohCtx, general.DoHURL, queryPkt, h.directDialer)
		cancel()
		if err == nil && len(respWire) > 0 {
			if general.DNSSniff && h.dnsCache != nil {
				dns.SniffDNSResponse(respWire, h.dnsCache)
			}
			_, _ = clientConn.Write(respWire)
			return
		}
	}

	// 5. Forward DNS query to real upstream UDP DNS over physical NIC
	upstreamDNS := customUpstream
	if upstreamDNS == "" {
		upstreamDNS = general.UpstreamDNS
	}
	if upstreamDNS == "" {
		upstreamDNS = net.JoinHostPort(meta.DstIP.String(), "53")
	}
	dialCtx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	up, err := h.directDialer.DialContext(dialCtx, "udp4", upstreamDNS)
	cancel()
	if err != nil {
		return
	}
	defer up.Close()

	_ = up.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := up.Write(queryPkt); err != nil {
		return
	}
	respBuf := make([]byte, 2048)
	rn, err := up.Read(respBuf)
	if err != nil || rn == 0 {
		return
	}
	if general.DNSSniff && h.dnsCache != nil {
		dns.SniffDNSResponse(respBuf[:rn], h.dnsCache)
	}
	_, _ = clientConn.Write(respBuf[:rn])
}

func (h *Handler) dialUpstream(ctx context.Context, match rules.MatchResult, targetAddr string) (net.Conn, error) {
	switch match.Action {
	case config.ActionDirect:
		return h.directDialer.DialContext(ctx, "tcp", targetAddr)
	case config.ActionTunnel:
		if h.tunnelMgr == nil {
			return nil, errors.New("SSH 隧道管理器未初始化")
		}
		return h.tunnelMgr.DialContext(ctx, match.TargetID, "tcp", targetAddr)
	case config.ActionV2Ray:
		if h.v2rayMgr == nil {
			return nil, errors.New("V2Ray 核心管理器未初始化")
		}
		return h.v2rayMgr.DialContext(ctx, "tcp", targetAddr)
	case config.ActionProxy:
		h.mu.RLock()
		pcfg, ok := h.proxyMap[match.TargetID]
		h.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("未找到代理服务器 %q", match.TargetID)
		}
		dialer, err := proxy.NewDialerFromConfig(pcfg, h.directDialer)
		if err != nil {
			return nil, err
		}
		return dialer.DialContext(ctx, "tcp", targetAddr)
	default:
		return h.directDialer.DialContext(ctx, "tcp", targetAddr)
	}
}

func (h *Handler) resolveTargetName(action, targetID string) string {
	switch action {
	case config.ActionDirect:
		return "Direct"
	case config.ActionBlock:
		return "Block"
	case config.ActionTunnel:
		if h.tunnelMgr != nil {
			return "SSH: " + h.tunnelMgr.TunnelName(targetID)
		}
		return "SSH: " + targetID
	case config.ActionV2Ray:
		if h.v2rayMgr != nil {
			return "V2Ray: " + h.v2rayMgr.ActiveNodeName()
		}
		return "V2Ray"
	case config.ActionProxy:
		h.mu.RLock()
		pcfg, ok := h.proxyMap[targetID]
		h.mu.RUnlock()
		if ok {
			return fmt.Sprintf("%s (%s)", pcfg.Name, pcfg.Type)
		}
		return "Proxy: " + targetID
	default:
		return action
	}
}

func (h *Handler) copyWithStats(connID int64, dst io.Writer, src io.Reader, isUpload bool) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			if wn > 0 {
				if isUpload {
					h.hub.AddConnectionTraffic(connID, int64(wn), 0)
				} else {
					h.hub.AddConnectionTraffic(connID, 0, int64(wn))
				}
			}
			if werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (h *Handler) isBypassedCore(meta interceptor.ConnMeta, dstIPStr string) bool {
	if meta.PID != 0 && meta.PID == h.selfPID {
		return true
	}
	if h.v2rayMgr != nil {
		if corePID := h.v2rayMgr.CorePID(); corePID != 0 && meta.PID == corePID {
			return true
		}
		if h.v2rayMgr.IsActiveServerIP(dstIPStr) {
			return true
		}
	}
	procLower := strings.ToLower(meta.ProcessName)
	if procLower == "xray.exe" || procLower == "v2ray.exe" || procLower == "myproxifier.exe" {
		return true
	}
	return false
}

func isServerSpeaksFirstPort(port uint16) bool {
	switch port {
	case 21, 22, 23, 25, 110, 143, 1433, 3306, 5432, 6379, 27017:
		return true
	default:
		return false
	}
}

type peekedConn struct {
	net.Conn
	buf []byte
}

func (p *peekedConn) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}
