package tunnel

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
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"myproxifier/internal/config"
	"myproxifier/internal/monitor"
	"myproxifier/internal/proxy"
)

// FingerprintSaveFunc is invoked when TOFU records a new SSH host key fingerprint.
type FingerprintSaveFunc func(tunnelID, fingerprint string)

// UpstreamResolver returns a proxy.Dialer for an SSH tunnel's upstream proxy chain
// (e.g. "v2ray", "proxy", or another "tunnel" for multi-hop ProxyJump).
type UpstreamResolver func(upstreamType, upstreamID string) proxy.Dialer

// Manager orchestrates all configured native SSH tunnels.
type Manager struct {
	mu               sync.RWMutex
	tunnels          map[string]*sshTunnel
	baseDialer       proxy.Dialer
	upstreamResolver UpstreamResolver
	hub              *monitor.Hub
	onSaveFP         FingerprintSaveFunc
}

// SetUpstreamResolver registers the resolver for SSH proxy chaining (V2Ray / Proxy / SSH ProxyJump).
func (m *Manager) SetUpstreamResolver(fn UpstreamResolver) {
	m.mu.Lock()
	m.upstreamResolver = fn
	for _, t := range m.tunnels {
		t.setUpstreamResolver(fn)
	}
	m.mu.Unlock()
}

// NewManager creates an SSH tunnel manager.
func NewManager(baseDialer proxy.Dialer, hub *monitor.Hub, onSaveFP FingerprintSaveFunc) *Manager {
	if baseDialer == nil {
		baseDialer = proxy.NewDirectDialer(15 * time.Second)
	}
	return &Manager{
		tunnels:    make(map[string]*sshTunnel),
		baseDialer: baseDialer,
		hub:        hub,
		onSaveFP:   onSaveFP,
	}
}

// Sync reconciles running tunnels against the latest TunnelConfig slice.
func (m *Manager) Sync(configs []config.TunnelConfig, autoStart bool) {
	desired := make(map[string]config.TunnelConfig, len(configs))
	for _, c := range configs {
		desired[c.ID] = c
	}

	m.mu.Lock()
	// Stop and remove deleted tunnels
	for id, t := range m.tunnels {
		if _, ok := desired[id]; !ok {
			t.stop()
			delete(m.tunnels, id)
			if m.hub != nil {
				m.hub.RemoveTunnelStatus(id)
			}
		}
	}

	// Add or update existing tunnels
	var toStart []*sshTunnel
	for _, cfg := range configs {
		existing, ok := m.tunnels[cfg.ID]
		if !ok {
			t := newSSHTunnel(cfg, m.baseDialer, m.upstreamResolver, m.hub, m.onSaveFP)
			m.tunnels[cfg.ID] = t
			t.publishStatus()
			if autoStart && cfg.Enabled && cfg.AutoConnect {
				toStart = append(toStart, t)
			}
			continue
		}

		needRestart := existing.configChanged(cfg)
		wasRunning := existing.isWantedRunning()
		existing.updateConfig(cfg)
		if needRestart && wasRunning {
			existing.stop()
			if cfg.Enabled {
				toStart = append(toStart, existing)
			}
		} else if !cfg.Enabled && wasRunning {
			existing.stop()
		}
		existing.publishStatus()
	}
	m.mu.Unlock()

	for _, t := range toStart {
		t.start()
	}
}

// Start connects the specified tunnel.
func (m *Manager) Start(id string) error {
	m.mu.RLock()
	t, ok := m.tunnels[id]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("未找到隧道 %q", id)
	}
	t.start()
	return nil
}

// Stop disconnects the specified tunnel and stops its local SOCKS5 listener.
func (m *Manager) Stop(id string) error {
	m.mu.RLock()
	t, ok := m.tunnels[id]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("未找到隧道 %q", id)
	}
	t.stop()
	return nil
}

// StopAll disconnects every tunnel cleanly.
func (m *Manager) StopAll() {
	m.mu.RLock()
	list := make([]*sshTunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		list = append(list, t)
	}
	m.mu.RUnlock()
	for _, t := range list {
		t.stop()
	}
}

// DialContext opens a direct-tcpip channel to addr through the specified SSH tunnel.
func (m *Manager) DialContext(ctx context.Context, tunnelID, network, addr string) (net.Conn, error) {
	m.mu.RLock()
	t, ok := m.tunnels[tunnelID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("SSH 隧道 %q 不存在", tunnelID)
	}
	return t.dialContext(ctx, network, addr)
}

// TunnelName returns the display name for a tunnel ID.
func (m *Manager) TunnelName(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t, ok := m.tunnels[id]; ok {
		return t.getConfig().Name
	}
	return id
}

// TestTunnel performs a one-shot SSH handshake (+ optional target dial) to verify a config.
func (m *Manager) TestTunnel(ctx context.Context, cfg config.TunnelConfig, targetHostPort string) proxy.CheckResult {
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	start := time.Now()
	dialer := m.resolveDialerFor(cfg)
	client, fp, err := dialSSH(cctx, cfg, dialer, nil)
	if err != nil {
		return proxy.CheckResult{
			OK:        false,
			LatencyMs: time.Since(start).Milliseconds(),
			Target:    fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
			Error:     err.Error(),
		}
	}
	defer client.Close()

	if targetHostPort != "" {
		conn, err := dialViaClient(cctx, client, "tcp", targetHostPort)
		if err != nil {
			return proxy.CheckResult{
				OK:        false,
				LatencyMs: time.Since(start).Milliseconds(),
				Target:    targetHostPort,
				Error:     fmt.Sprintf("SSH 已连通但转发 %s 失败: %v", targetHostPort, err),
			}
		}
		_ = conn.Close()
	}

	latency := time.Since(start).Milliseconds()
	return proxy.CheckResult{
		OK:        true,
		LatencyMs: latency,
		Target:    fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Message:   fmt.Sprintf("SSH 隧道验证成功 (%dms, 指纹 %s)", latency, fp),
	}
}

func (m *Manager) resolveDialerFor(cfg config.TunnelConfig) proxy.Dialer {
	m.mu.RLock()
	resolver := m.upstreamResolver
	base := m.baseDialer
	m.mu.RUnlock()
	if cfg.UpstreamType != "" && resolver != nil {
		if cfg.UpstreamType == "tunnel" && cfg.UpstreamID == cfg.ID {
			return base
		}
		if d := resolver(cfg.UpstreamType, cfg.UpstreamID); d != nil {
			return d
		}
	}
	return base
}

type sshTunnel struct {
	mu               sync.RWMutex
	cfg              config.TunnelConfig
	baseDialer       proxy.Dialer
	upstreamResolver UpstreamResolver
	hub              *monitor.Hub
	onSaveFP         FingerprintSaveFunc

	wantedRunning        bool
	cancel               context.CancelFunc
	client               *ssh.Client
	socksServer          *proxy.SOCKS5Server
	localForwarders      []net.Listener
	activeForwards       []string
	remoteForwarders     []net.Listener
	activeRemoteForwards []string

	state          string
	connectedAt    *time.Time
	reconnectCount int
	latencyMs      int64
	fingerprint    string
	lastError      string

	activeChannels atomic.Int64
	bytesSent      atomic.Int64
	bytesRecv      atomic.Int64
}

func newSSHTunnel(cfg config.TunnelConfig, base proxy.Dialer, resolver UpstreamResolver, hub *monitor.Hub, onSaveFP FingerprintSaveFunc) *sshTunnel {
	return &sshTunnel{
		cfg:              cfg,
		baseDialer:       base,
		upstreamResolver: resolver,
		hub:              hub,
		onSaveFP:         onSaveFP,
		state:            "disconnected",
		fingerprint:      cfg.KnownHostFingerprint,
	}
}

func (t *sshTunnel) setUpstreamResolver(fn UpstreamResolver) {
	t.mu.Lock()
	t.upstreamResolver = fn
	t.mu.Unlock()
}

func (t *sshTunnel) effectiveDialer(cfg config.TunnelConfig) proxy.Dialer {
	t.mu.RLock()
	resolver := t.upstreamResolver
	base := t.baseDialer
	t.mu.RUnlock()
	if cfg.UpstreamType != "" && resolver != nil {
		if cfg.UpstreamType == "tunnel" && cfg.UpstreamID == cfg.ID {
			return base
		}
		if d := resolver(cfg.UpstreamType, cfg.UpstreamID); d != nil {
			return d
		}
	}
	return base
}

func (t *sshTunnel) getConfig() config.TunnelConfig {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.cfg
}

func (t *sshTunnel) updateConfig(cfg config.TunnelConfig) {
	t.mu.Lock()
	t.cfg = cfg
	if cfg.KnownHostFingerprint != "" {
		t.fingerprint = cfg.KnownHostFingerprint
	}
	t.mu.Unlock()
}

func (t *sshTunnel) configChanged(next config.TunnelConfig) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	c := t.cfg
	return c.Host != next.Host ||
		c.Port != next.Port ||
		c.Username != next.Username ||
		c.AuthType != next.AuthType ||
		c.PrivateKeyPath != next.PrivateKeyPath ||
		c.Passphrase != next.Passphrase ||
		c.Password != next.Password ||
		c.ExposeLocalSocks != next.ExposeLocalSocks ||
		c.LocalSocksAddr != next.LocalSocksAddr ||
		c.UpstreamType != next.UpstreamType ||
		c.UpstreamID != next.UpstreamID ||
		localForwardsChanged(c.LocalForwards, next.LocalForwards) ||
		localForwardsChanged(c.RemoteForwards, next.RemoteForwards) ||
		c.KeepaliveInterval != next.KeepaliveInterval ||
		c.HostKeyPolicy != next.HostKeyPolicy
}

func localForwardsChanged(a, b []config.PortForwardConfig) bool {
	if len(a) != len(b) {
		return true
	}
	for i := range a {
		if a[i].BindAddr != b[i].BindAddr ||
			a[i].LocalPort != b[i].LocalPort ||
			a[i].RemoteHost != b[i].RemoteHost ||
			a[i].RemotePort != b[i].RemotePort {
			return true
		}
	}
	return false
}

func (t *sshTunnel) isWantedRunning() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.wantedRunning
}

func (t *sshTunnel) start() {
	t.mu.Lock()
	if t.wantedRunning {
		t.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.wantedRunning = true
	t.cancel = cancel
	t.reconnectCount = 0
	t.lastError = ""
	t.state = "connecting"
	cfg := t.cfg
	t.mu.Unlock()

	t.publishStatus()
	t.log("info", "正在连接 SSH 隧道 [%s] (%s@%s:%d)...", cfg.Name, cfg.Username, cfg.Host, cfg.Port)
	go t.runLoop(ctx)
}

func (t *sshTunnel) stop() {
	t.mu.Lock()
	wasRunning := t.wantedRunning
	t.wantedRunning = false
	cancel := t.cancel
	t.cancel = nil
	client := t.client
	t.client = nil
	socks := t.socksServer
	t.socksServer = nil
	forwarders := t.localForwarders
	t.localForwarders = nil
	t.activeForwards = nil
	rforwarders := t.remoteForwarders
	t.remoteForwarders = nil
	t.activeRemoteForwards = nil
	t.state = "disconnected"
	t.connectedAt = nil
	t.lastError = ""
	name := t.cfg.Name
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, ln := range forwarders {
		_ = ln.Close()
	}
	for _, ln := range rforwarders {
		_ = ln.Close()
	}
	if socks != nil {
		_ = socks.Close()
	}
	if client != nil {
		_ = client.Close()
	}
	t.publishStatus()
	if wasRunning {
		t.log("info", "SSH 隧道 [%s] 已断开", name)
	}
}

func (t *sshTunnel) runLoop(ctx context.Context) {
	backoff := 0 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		cfg := t.getConfig()

		if backoff > 0 {
			t.mu.Lock()
			t.state = "reconnecting"
			t.reconnectCount++
			attempt := t.reconnectCount
			t.mu.Unlock()
			t.publishStatus()
			t.log("warn", "SSH 隧道 [%s] 将在 %s 后进行第 %d 次重连...", cfg.Name, backoff, attempt)

			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
		}

		t.mu.Lock()
		t.state = "connecting"
		t.mu.Unlock()
		t.publishStatus()

		start := time.Now()
		client, fp, err := dialSSH(ctx, cfg, t.effectiveDialer(cfg), func(newFP string) {
			t.mu.Lock()
			t.cfg.KnownHostFingerprint = newFP
			t.fingerprint = newFP
			t.mu.Unlock()
			if t.onSaveFP != nil {
				t.onSaveFP(cfg.ID, newFP)
			}
		})
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			t.mu.Lock()
			t.state = "error"
			t.lastError = err.Error()
			t.connectedAt = nil
			t.mu.Unlock()
			t.publishStatus()
			t.log("error", "SSH 隧道 [%s] 连接失败: %v", cfg.Name, err)

			if !cfg.AutoReconnect {
				t.mu.Lock()
				t.wantedRunning = false
				t.mu.Unlock()
				return
			}
			backoff = nextBackoff(backoff, time.Duration(cfg.ReconnectDelaySec)*time.Second)
			continue
		}

		// Connected! Start optional local SOCKS5 listener (-D) and static local port forwards (-L).
		now := time.Now()
		latency := time.Since(start).Milliseconds()

		// Publish the live client before starting listeners so early incoming connections can dial immediately.
		t.mu.Lock()
		if ctx.Err() != nil {
			t.mu.Unlock()
			_ = client.Close()
			return
		}
		t.client = client
		t.mu.Unlock()

		var localSocks *proxy.SOCKS5Server
		var boundAddr string
		if cfg.ExposeLocalSocks && cfg.LocalSocksAddr != "" {
			srv := &proxy.SOCKS5Server{
				ListenAddr: cfg.LocalSocksAddr,
				Dial: func(dctx context.Context, network, addr string) (net.Conn, error) {
					return t.dialContext(dctx, network, addr)
				},
				OnTraffic: func(sent, recv int64) {
					if t.hub != nil {
						t.hub.AddGlobalTraffic(sent, recv)
					}
				},
			}
			if addr, lerr := srv.Start(); lerr != nil {
				t.log("warn", "SSH 隧道 [%s] 启动本地 SOCKS5 监听 %s 失败: %v", cfg.Name, cfg.LocalSocksAddr, lerr)
			} else {
				localSocks = srv
				boundAddr = addr
			}
		}

		localForwarders, activeForwards := t.startLocalForwards(ctx, cfg)
		remoteForwarders, activeRemoteForwards := t.startRemoteForwards(ctx, client, cfg)

		t.mu.Lock()
		if ctx.Err() != nil {
			t.mu.Unlock()
			for _, ln := range localForwarders {
				_ = ln.Close()
			}
			for _, ln := range remoteForwarders {
				_ = ln.Close()
			}
			if localSocks != nil {
				_ = localSocks.Close()
			}
			_ = client.Close()
			return
		}
		t.socksServer = localSocks
		t.localForwarders = localForwarders
		t.activeForwards = activeForwards
		t.remoteForwarders = remoteForwarders
		t.activeRemoteForwards = activeRemoteForwards
		t.state = "connected"
		t.connectedAt = &now
		t.latencyMs = latency
		t.fingerprint = fp
		t.lastError = ""
		t.mu.Unlock()
		backoff = 0
		t.publishStatus()

		var parts []string
		if boundAddr != "" {
			parts = append(parts, fmt.Sprintf("本地 SOCKS5: %s", boundAddr))
		}
		if len(activeForwards) > 0 {
			parts = append(parts, fmt.Sprintf("本地转发(-L): %d/%d", len(activeForwards), len(cfg.LocalForwards)))
		}
		if len(activeRemoteForwards) > 0 {
			parts = append(parts, fmt.Sprintf("远程转发(-R): %d/%d", len(activeRemoteForwards), len(cfg.RemoteForwards)))
		}
		if len(parts) > 0 {
			t.log("info", "SSH 隧道 [%s] 已连接 (%dms)，%s", cfg.Name, latency, strings.Join(parts, "；"))
		} else {
			t.log("info", "SSH 隧道 [%s] 已连接 (%dms，内置直连通道就绪)", cfg.Name, latency)
		}

		// Run keepalive + wait until disconnection
		reason := t.watchConnection(ctx, client, cfg)

		// Clean up broken client & local/remote listeners before reconnecting
		t.mu.Lock()
		if t.client == client {
			t.client = nil
		}
		if t.socksServer == localSocks {
			t.socksServer = nil
		}
		if len(t.localForwarders) > 0 {
			t.localForwarders = nil
			t.activeForwards = nil
		}
		if len(t.remoteForwarders) > 0 {
			t.remoteForwarders = nil
			t.activeRemoteForwards = nil
		}
		t.connectedAt = nil
		t.mu.Unlock()
		for _, ln := range localForwarders {
			_ = ln.Close()
		}
		for _, ln := range remoteForwarders {
			_ = ln.Close()
		}
		if localSocks != nil {
			_ = localSocks.Close()
		}
		_ = client.Close()

		if ctx.Err() != nil {
			return
		}

		t.mu.Lock()
		t.state = "error"
		t.lastError = reason
		t.mu.Unlock()
		t.publishStatus()
		t.log("warn", "SSH 隧道 [%s] 连接中断: %s", cfg.Name, reason)

		if !cfg.AutoReconnect {
			t.mu.Lock()
			t.wantedRunning = false
			t.mu.Unlock()
			return
		}
		backoff = time.Duration(cfg.ReconnectDelaySec) * time.Second
	}
}

func (t *sshTunnel) watchConnection(ctx context.Context, client *ssh.Client, cfg config.TunnelConfig) string {
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- client.Wait()
	}()

	interval := time.Duration(cfg.KeepaliveInterval) * time.Second
	if interval <= 0 {
		interval = 60 * time.Second
	}
	maxMissed := cfg.KeepaliveMaxMissed
	if maxMissed <= 0 {
		maxMissed = 3
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	missed := 0
	for {
		select {
		case <-ctx.Done():
			return "用户主动停止"
		case err := <-waitCh:
			if err == nil {
				return "远端关闭了 SSH 会话"
			}
			return err.Error()
		case <-ticker.C:
			probeDone := make(chan error, 1)
			go func() {
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				probeDone <- err
			}()

			select {
			case <-ctx.Done():
				return "用户主动停止"
			case err := <-waitCh:
				if err == nil {
					return "远端关闭了 SSH 会话"
				}
				return err.Error()
			case err := <-probeDone:
				if err != nil {
					missed++
					if missed >= maxMissed {
						return fmt.Sprintf("连续 %d 次心跳超时/失败: %v", missed, err)
					}
				} else {
					missed = 0
				}
			case <-time.After(15 * time.Second):
				missed++
				if missed >= maxMissed {
					return fmt.Sprintf("连续 %d 次心跳无响应", missed)
				}
			}
		}
	}
}

func (t *sshTunnel) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	t.mu.RLock()
	client := t.client
	name := t.cfg.Name
	t.mu.RUnlock()
	if client == nil {
		return nil, fmt.Errorf("SSH 隧道 [%s] 未连接", name)
	}
	conn, err := dialViaClient(ctx, client, network, addr)
	if err != nil {
		return nil, fmt.Errorf("SSH 隧道 [%s] 转发 %s 失败: %w", name, addr, err)
	}
	t.activeChannels.Add(1)
	return &countedTunnelConn{Conn: conn, tunnel: t}, nil
}

func (t *sshTunnel) startLocalForwards(ctx context.Context, cfg config.TunnelConfig) ([]net.Listener, []string) {
	if len(cfg.LocalForwards) == 0 {
		return nil, nil
	}
	listeners := make([]net.Listener, 0, len(cfg.LocalForwards))
	active := make([]string, 0, len(cfg.LocalForwards))
	for _, fw := range cfg.LocalForwards {
		if fw.LocalPort < 0 || fw.LocalPort > 65535 || strings.TrimSpace(fw.RemoteHost) == "" || fw.RemotePort <= 0 || fw.RemotePort > 65535 {
			t.log("warn", "SSH 隧道 [%s] 跳过无效的本地转发规则: %+v", cfg.Name, fw)
			continue
		}
		bindAddr := strings.TrimSpace(fw.BindAddr)
		if bindAddr == "" {
			bindAddr = "127.0.0.1"
		}
		listenAddr := net.JoinHostPort(bindAddr, strconv.Itoa(fw.LocalPort))
		targetAddr := net.JoinHostPort(strings.TrimSpace(fw.RemoteHost), strconv.Itoa(fw.RemotePort))
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			t.log("warn", "SSH 隧道 [%s] 启动本地端口转发 %s -> %s 失败: %v", cfg.Name, listenAddr, targetAddr, err)
			continue
		}
		actualAddr := ln.Addr().String()
		listeners = append(listeners, ln)
		active = append(active, fmt.Sprintf("%s -> %s", actualAddr, targetAddr))
		go t.serveLocalForward(ctx, ln, targetAddr)
	}
	return listeners, active
}

func (t *sshTunnel) serveLocalForward(ctx context.Context, ln net.Listener, targetAddr string) {
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			remoteConn, err := t.dialContext(dctx, "tcp", targetAddr)
			cancel()
			if err != nil {
				t.log("warn", "SSH 本地转发目标 %s 失败: %v", targetAddr, err)
				return
			}
			defer remoteConn.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				n, _ := io.Copy(remoteConn, c)
				if cw, ok := remoteConn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				if t.hub != nil && n > 0 {
					t.hub.AddGlobalTraffic(n, 0)
				}
			}()

			n, _ := io.Copy(c, remoteConn)
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			if t.hub != nil && n > 0 {
				t.hub.AddGlobalTraffic(0, n)
			}
			<-done
		}(clientConn)
	}
}

func (t *sshTunnel) startRemoteForwards(ctx context.Context, client *ssh.Client, cfg config.TunnelConfig) ([]net.Listener, []string) {
	if len(cfg.RemoteForwards) == 0 {
		return nil, nil
	}
	listeners := make([]net.Listener, 0, len(cfg.RemoteForwards))
	active := make([]string, 0, len(cfg.RemoteForwards))
	for _, rfw := range cfg.RemoteForwards {
		if rfw.RemotePort <= 0 || rfw.RemotePort > 65535 || rfw.LocalPort <= 0 || rfw.LocalPort > 65535 {
			t.log("warn", "SSH 隧道 [%s] 跳过无效的远程转发规则 (-R): %+v", cfg.Name, rfw)
			continue
		}
		bindAddr := strings.TrimSpace(rfw.BindAddr)
		if bindAddr == "" {
			bindAddr = "127.0.0.1"
		}
		localHost := strings.TrimSpace(rfw.RemoteHost)
		if localHost == "" {
			localHost = "127.0.0.1"
		}
		remoteListen := net.JoinHostPort(bindAddr, strconv.Itoa(rfw.RemotePort))
		localTarget := net.JoinHostPort(localHost, strconv.Itoa(rfw.LocalPort))
		ln, err := client.Listen("tcp", remoteListen)
		if err != nil {
			t.log("warn", "SSH 隧道 [%s] 启动远程转发 %s -> %s 失败: %v", cfg.Name, remoteListen, localTarget, err)
			continue
		}
		listeners = append(listeners, ln)
		active = append(active, fmt.Sprintf("%s -> %s", remoteListen, localTarget))
		go t.serveRemoteForward(ctx, ln, localTarget)
	}
	return listeners, active
}

func (t *sshTunnel) serveRemoteForward(ctx context.Context, ln net.Listener, localTarget string) {
	for {
		remoteConn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(rc net.Conn) {
			defer rc.Close()
			lc, err := net.DialTimeout("tcp", localTarget, 10*time.Second)
			if err != nil {
				t.log("warn", "SSH 远程转发连接本地目标 %s 失败: %v", localTarget, err)
				return
			}
			defer lc.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				n, _ := io.Copy(lc, rc)
				if cw, ok := lc.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				if t.hub != nil && n > 0 {
					t.hub.AddGlobalTraffic(0, n)
				}
			}()
			n, _ := io.Copy(rc, lc)
			if cw, ok := rc.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			if t.hub != nil && n > 0 {
				t.hub.AddGlobalTraffic(n, 0)
			}
			<-done
		}(remoteConn)
	}
}

func (t *sshTunnel) publishStatus() {
	if t.hub == nil {
		return
	}
	t.mu.RLock()
	var socksAddr string
	if t.socksServer != nil {
		socksAddr = t.socksServer.Addr()
	} else if t.cfg.ExposeLocalSocks {
		socksAddr = t.cfg.LocalSocksAddr
	}
	var activeFws []string
	if len(t.activeForwards) > 0 {
		activeFws = make([]string, len(t.activeForwards))
		copy(activeFws, t.activeForwards)
	}
	var activeRemoteFws []string
	if len(t.activeRemoteForwards) > 0 {
		activeRemoteFws = make([]string, len(t.activeRemoteForwards))
		copy(activeRemoteFws, t.activeRemoteForwards)
	}
	var connAt *time.Time
	if t.connectedAt != nil {
		cp := *t.connectedAt
		connAt = &cp
	}
	st := monitor.TunnelStatus{
		ID:                   t.cfg.ID,
		Name:                 t.cfg.Name,
		Host:                 t.cfg.Host,
		Port:                 t.cfg.Port,
		Username:             t.cfg.Username,
		State:                t.state,
		LocalSocksAddr:       socksAddr,
		ActiveForwards:       activeFws,
		ActiveRemoteForwards: activeRemoteFws,
		ConnectedAt:          connAt,
		ReconnectCount: t.reconnectCount,
		ActiveChannels: t.activeChannels.Load(),
		BytesSent:      t.bytesSent.Load(),
		BytesRecv:      t.bytesRecv.Load(),
		LatencyMs:      t.latencyMs,
		Fingerprint:    t.fingerprint,
		LastError:      t.lastError,
	}
	t.mu.RUnlock()
	t.hub.SetTunnelStatus(st)
}

func (t *sshTunnel) log(level, format string, args ...interface{}) {
	if t.hub != nil {
		t.hub.Log(level, "tunnel", format, args...)
	}
}

type countedTunnelConn struct {
	net.Conn
	tunnel *sshTunnel
	closed atomic.Bool
}

func (c *countedTunnelConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.tunnel.bytesRecv.Add(int64(n))
	}
	return n, err
}

func (c *countedTunnelConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.tunnel.bytesSent.Add(int64(n))
	}
	return n, err
}

func (c *countedTunnelConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.tunnel.activeChannels.Add(-1)
		c.tunnel.publishStatus()
	}
	return c.Conn.Close()
}

func nextBackoff(cur, initial time.Duration) time.Duration {
	if initial <= 0 {
		initial = 5 * time.Second
	}
	if cur <= 0 {
		return initial
	}
	next := cur * 2
	if next > 60*time.Second {
		return 60 * time.Second
	}
	return next
}

func dialSSH(ctx context.Context, cfg config.TunnelConfig, base proxy.Dialer, onTOFU func(fp string)) (*ssh.Client, string, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, "", errors.New("SSH 主机地址不能为空")
	}
	if strings.TrimSpace(cfg.Username) == "" {
		return nil, "", errors.New("SSH 用户名不能为空")
	}
	authMethods, err := buildAuthMethods(cfg)
	if err != nil {
		return nil, "", err
	}

	var negotiatedFP string
	hostKeyCb := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		negotiatedFP = fp
		switch cfg.HostKeyPolicy {
		case config.HostKeyPolicyInsecure:
			return nil
		case config.HostKeyPolicyStrict:
			if cfg.KnownHostFingerprint == "" {
				return fmt.Errorf("严格校验模式下未配置主机指纹 (服务器指纹: %s)", fp)
			}
			if cfg.KnownHostFingerprint != fp {
				return fmt.Errorf("SSH 主机指纹不匹配! 期望 %s, 实际 %s", cfg.KnownHostFingerprint, fp)
			}
			return nil
		default: // TOFU
			if cfg.KnownHostFingerprint == "" {
				if onTOFU != nil {
					onTOFU(fp)
				}
				return nil
			}
			if cfg.KnownHostFingerprint != fp {
				return fmt.Errorf("SSH 主机指纹已变更 (疑似中间人或服务器重装)! 记录 %s, 当前 %s", cfg.KnownHostFingerprint, fp)
			}
			return nil
		}
	}

	sshCfg := &ssh.ClientConfig{
		User:            cfg.Username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCb,
		Timeout:         15 * time.Second,
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	rawConn, err := base.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", fmt.Errorf("连接 %s 失败: %w", addr, err)
	}

	// Respect ctx cancellation during SSH handshake
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
		case <-done:
		}
	}()

	_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	close(done)
	if err != nil {
		_ = rawConn.Close()
		return nil, "", fmt.Errorf("SSH 握手/认证失败: %w", err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	return ssh.NewClient(c, chans, reqs), negotiatedFP, nil
}

func buildAuthMethods(cfg config.TunnelConfig) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if cfg.AuthType == config.AuthTypeKey || cfg.PrivateKeyPath != "" {
		if cfg.PrivateKeyPath == "" {
			return nil, errors.New("私钥认证模式下未指定私钥文件路径")
		}
		keyBytes, err := os.ReadFile(cfg.PrivateKeyPath)
		if err != nil {
			return nil, fmt.Errorf("读取私钥文件 %q 失败: %w", cfg.PrivateKeyPath, err)
		}
		var signer ssh.Signer
		if cfg.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(cfg.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("解析私钥失败: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		methods = append(methods, ssh.Password(cfg.Password))
	}
	if len(methods) == 0 {
		return nil, errors.New("请配置私钥文件或密码进行 SSH 认证")
	}
	return methods, nil
}

func dialViaClient(ctx context.Context, client *ssh.Client, network, addr string) (net.Conn, error) {
	type res struct {
		conn net.Conn
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		conn, err := client.Dial(network, addr)
		ch <- res{conn: conn, err: err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			r := <-ch
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		return r.conn, r.err
	}
}
