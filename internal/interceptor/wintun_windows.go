//go:build windows

package interceptor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"myproxifier/internal/config"
	"myproxifier/internal/monitor"
	"myproxifier/internal/proxy"
)

const (
	tunNICID       tcpip.NICID = 1
	wintunRingSize uint32      = 0x400000 // 4 MiB ring buffer
)

// WintunInterceptor captures Windows system traffic via Wintun + gVisor Netstack.
type WintunInterceptor struct {
	mu           sync.Mutex
	profile      config.Profile
	handler      TrafficHandler
	directDialer *proxy.DirectDialer
	hub          *monitor.Hub
	procs        *ProcessResolver

	running         bool
	cancel          context.CancelFunc
	adapter         *wintun.Adapter
	session         wintun.Session
	ipStack         *stack.Stack
	linkEP          *channel.Endpoint
	installedRoutes []string
	protectedIPs    map[string]bool
	wg              sync.WaitGroup
}

// NewWintunInterceptor constructs a Wintun + gVisor interceptor.
func NewWintunInterceptor(profile config.Profile, handler TrafficHandler, directDialer *proxy.DirectDialer, hub *monitor.Hub) *WintunInterceptor {
	return &WintunInterceptor{
		profile:      profile,
		handler:      handler,
		directDialer: directDialer,
		hub:          hub,
		procs:        NewProcessResolver(),
	}
}

// UpdateProfile refreshes configuration and live-syncs Wintun routes if currently running.
func (w *WintunInterceptor) UpdateProfile(p config.Profile) {
	w.mu.Lock()
	w.profile = p
	running := w.running
	curRoutes := append([]string(nil), w.installedRoutes...)
	protected := w.protectedIPs
	tunName := p.General.TunName
	tunAddr := p.General.TunAddress
	w.mu.Unlock()

	if running {
		desired := ExtractDesiredRoutes(p, protected)
		nextRoutes := syncTunRoutes(tunName, tunAddr, curRoutes, desired)
		w.mu.Lock()
		w.installedRoutes = nextRoutes
		w.mu.Unlock()
		w.log("info", "Wintun 路由已热更新（模式: %s，活跃路由 %d 条）", p.General.RouteMode, len(nextRoutes))
	}
}

// Running reports whether the Wintun interceptor is active.
func (w *WintunInterceptor) Running() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.running
}

// Start creates the Wintun adapter, installs bypass NIC binding, sets exact rule/global routes,
// and starts the gVisor TCP/UDP forwarders.
func (w *WintunInterceptor) Start(parentCtx context.Context) error {
	w.mu.Lock()
	if w.running {
		w.mu.Unlock()
		return nil
	}
	profile := w.profile
	cfg := profile.General
	w.mu.Unlock()

	if !IsAdmin() {
		return errors.New("启动透明拦截需要管理员权限，请以“管理员身份运行”本程序")
	}

	if err := ensureWintunDLLSearchPath(); err != nil {
		return err
	}

	// Capture real physical interface & protected local IPs BEFORE installing Wintun routes!
	physNIC := GetDefaultPhysicalInterface()
	if physNIC.Index == 0 {
		return errors.New("未能检测到可用的物理网络出口网卡")
	}
	protectedIPs := GetLocalProtectedIPs()
	if w.directDialer != nil {
		w.directDialer.SetInterfaceIndex(physNIC.Index)
	}
	w.log("info", "已锁定物理出口网卡: %s (索引 %d，自动跳过 singbox_tun 等虚拟网卡防止环路)", physNIC.Name, physNIC.Index)

	desiredRoutes := ExtractDesiredRoutes(profile, protectedIPs)
	if cfg.RouteMode == config.RouteModeRules && len(desiredRoutes) == 0 {
		w.log("warn", "当前为“精准规则路由模式”，但启用的代理/隧道规则中尚未配置具体 IP 或 CIDR，流量暂不会被导入 Wintun")
	}

	tunName := cfg.TunName
	if tunName == "" {
		tunName = "MyProxifier"
	}
	adapter, err := wintun.CreateAdapter(tunName, "MyProxifier", nil)
	if err != nil {
		if w.directDialer != nil {
			w.directDialer.SetInterfaceIndex(0)
		}
		return fmt.Errorf("创建 Wintun 虚拟网卡失败: %w", err)
	}

	session, err := adapter.StartSession(wintunRingSize)
	if err != nil {
		_ = adapter.Close()
		if w.directDialer != nil {
			w.directDialer.SetInterfaceIndex(0)
		}
		return fmt.Errorf("启动 Wintun 会话失败: %w", err)
	}

	mtu := cfg.TunMTU
	if mtu <= 0 {
		mtu = 1500
	}
	installedRoutes, err := configureTunInterface(tunName, cfg.TunAddress, mtu, desiredRoutes)
	if err != nil {
		session.End()
		_ = adapter.Close()
		if w.directDialer != nil {
			w.directDialer.SetInterfaceIndex(0)
		}
		return err
	}

	ctx, cancel := context.WithCancel(parentCtx)
	ipStack, linkEP, err := w.buildNetstack(ctx, uint32(mtu))
	if err != nil {
		cancel()
		cleanupTunRoutes(tunName, installedRoutes)
		session.End()
		_ = adapter.Close()
		if w.directDialer != nil {
			w.directDialer.SetInterfaceIndex(0)
		}
		return err
	}

	w.mu.Lock()
	w.running = true
	w.cancel = cancel
	w.adapter = adapter
	w.session = session
	w.ipStack = ipStack
	w.linkEP = linkEP
	w.installedRoutes = installedRoutes
	w.protectedIPs = protectedIPs
	w.mu.Unlock()

	if w.hub != nil {
		w.hub.SetIntercepting(true)
	}

	w.wg.Add(2)
	go w.tunToStackLoop(ctx, session, linkEP)
	go w.stackToTunLoop(ctx, session, linkEP)

	modeLabel := "精准规则路由模式（与 singbox_tun 共存）"
	if cfg.RouteMode == config.RouteModeGlobal {
		modeLabel = "全局透明拦截模式"
	}
	w.log("info", "透明流量拦截已启动 [%s] (Wintun: %s, 地址: %s, 已注入路由 %d 条)",
		modeLabel, tunName, cfg.TunAddress, len(installedRoutes))
	return nil
}

// Stop tears down routes, gVisor stack, and the Wintun adapter cleanly.
func (w *WintunInterceptor) Stop() error {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return nil
	}
	w.running = false
	cancel := w.cancel
	adapter := w.adapter
	session := w.session
	ipStack := w.ipStack
	linkEP := w.linkEP
	tunName := w.profile.General.TunName
	installedRoutes := w.installedRoutes
	w.cancel = nil
	w.adapter = nil
	w.ipStack = nil
	w.linkEP = nil
	w.installedRoutes = nil
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if w.hub != nil {
		w.hub.SetIntercepting(false)
	}

	cleanupTunRoutes(tunName, installedRoutes)
	if linkEP != nil {
		linkEP.Close()
	}
	if ipStack != nil {
		ipStack.Close()
	}
	session.End()
	if adapter != nil {
		_ = adapter.Close()
	}
	if w.directDialer != nil {
		w.directDialer.SetInterfaceIndex(0)
	}

	// Wait briefly for packet pumps to exit
	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}

	w.log("info", "透明流量拦截已停止，系统网络已恢复默认直连")
	return nil
}

func (w *WintunInterceptor) buildNetstack(ctx context.Context, mtu uint32) (*stack.Stack, *channel.Endpoint, error) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	linkEP := channel.New(512, mtu, "")
	if tcpipErr := s.CreateNIC(tunNICID, linkEP); tcpipErr != nil {
		return nil, nil, fmt.Errorf("gVisor CreateNIC: %s", tcpipErr)
	}
	// Accept packets destined for any IP address (transparent proxy mode).
	if tcpipErr := s.SetPromiscuousMode(tunNICID, true); tcpipErr != nil {
		return nil, nil, fmt.Errorf("gVisor SetPromiscuousMode: %s", tcpipErr)
	}
	if tcpipErr := s.SetSpoofing(tunNICID, true); tcpipErr != nil {
		return nil, nil, fmt.Errorf("gVisor SetSpoofing: %s", tcpipErr)
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunNICID},
		{Destination: header.IPv6EmptySubnet, NIC: tunNICID},
	})

	// Enable TCP SACK for better throughput
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)

	// TCP Forwarder
	tcpFwd := tcp.NewForwarder(s, 0, 2048, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)

		// Enable TCP keepalive on client side
		ep.SocketOptions().SetKeepAlive(true)

		clientConn := gonet.NewTCPConn(&wq, ep)
		srcIP := net.IP(id.RemoteAddress.AsSlice())
		dstIP := net.IP(id.LocalAddress.AsSlice())
		proc := w.procs.LookupTCP(srcIP, id.RemotePort)

		meta := ConnMeta{
			Protocol:    "TCP",
			PID:         proc.PID,
			ProcessName: proc.Name,
			ProcessPath: proc.Path,
			SrcIP:       srcIP,
			SrcPort:     id.RemotePort,
			DstIP:       dstIP,
			DstPort:     id.LocalPort,
		}
		go w.handler.HandleTCP(ctx, clientConn, meta)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP Forwarder (handles DNS interception + generic UDP)
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		clientConn := gonet.NewUDPConn(&wq, ep)
		srcIP := net.IP(id.RemoteAddress.AsSlice())
		dstIP := net.IP(id.LocalAddress.AsSlice())
		proc := w.procs.LookupUDP(srcIP, id.RemotePort)

		meta := ConnMeta{
			Protocol:    "UDP",
			PID:         proc.PID,
			ProcessName: proc.Name,
			ProcessPath: proc.Path,
			SrcIP:       srcIP,
			SrcPort:     id.RemotePort,
			DstIP:       dstIP,
			DstPort:     id.LocalPort,
		}
		go w.handler.HandleUDP(ctx, clientConn, meta)
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return s, linkEP, nil
}

func (w *WintunInterceptor) tunToStackLoop(ctx context.Context, session wintun.Session, linkEP *channel.Endpoint) {
	defer w.wg.Done()
	readWait := session.ReadWaitEvent()

	for {
		if ctx.Err() != nil {
			return
		}
		pkt, err := session.ReceivePacket()
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				_, _ = windows.WaitForSingleObject(readWait, 100)
				continue
			}
			if ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}

		if len(pkt) >= 1 {
			ver := pkt[0] >> 4
			var proto tcpip.NetworkProtocolNumber
			if ver == 4 {
				proto = ipv4.ProtocolNumber
			} else if ver == 6 {
				proto = ipv6.ProtocolNumber
			}
			if proto != 0 {
				raw := make([]byte, len(pkt))
				copy(raw, pkt)
				pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(raw),
				})
				linkEP.InjectInbound(proto, pb)
				pb.DecRef()
			}
		}
		session.ReleaseReceivePacket(pkt)
	}
}

func (w *WintunInterceptor) stackToTunLoop(ctx context.Context, session wintun.Session, linkEP *channel.Endpoint) {
	defer w.wg.Done()
	for {
		pkt := linkEP.ReadContext(ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		raw := view.AsSlice()
		if len(raw) > 0 {
			out, err := session.AllocateSendPacket(len(raw))
			if err == nil {
				copy(out, raw)
				session.SendPacket(out)
			}
		}
		view.Release()
		pkt.DecRef()
	}
}

func (w *WintunInterceptor) log(level, format string, args ...interface{}) {
	if w.hub != nil {
		w.hub.Log(level, "system", format, args...)
	}
}

func ensureWintunDLLSearchPath() error {
	exePath, _ := os.Executable()
	exeDir := filepath.Dir(exePath)
	wd, _ := os.Getwd()

	candidates := []string{
		exeDir,
		filepath.Join(exeDir, "third_party", "wintun", "wintun", "bin", "amd64"),
		wd,
		filepath.Join(wd, "third_party", "wintun", "wintun", "bin", "amd64"),
	}
	for _, dir := range candidates {
		dllPath := filepath.Join(dir, "wintun.dll")
		if _, err := os.Stat(dllPath); err == nil {
			_ = windows.SetDllDirectory(dir)
			return nil
		}
	}
	return errors.New("未找到 wintun.dll，请确保 wintun.dll 与程序同目录或位于 third_party/wintun/wintun/bin/amd64/")
}
