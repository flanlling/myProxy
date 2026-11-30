//go:build windows

package v2ray

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"myproxifier/internal/config"
	"myproxifier/internal/monitor"
	"myproxifier/internal/proxy"
)

// Manager supervises the embedded/sidecar Xray-core process, exposes its local SOCKS5/HTTP
// ports, tracks its PID for zero-loop Wintun bypass, and supports hot node switching.
type Manager struct {
	mu           sync.Mutex
	cfg          config.V2RayConfig
	directDialer proxy.Dialer
	hub          *monitor.Hub

	cmd          *exec.Cmd
	corePID      atomic.Uint32
	running      bool
	activeNode   *config.V2RayNode
	activeIPs    []string
	configFile   string
	lastError    string
	startedAt    *time.Time
}

// NewManager constructs a V2Ray/Xray core manager.
func NewManager(cfg config.V2RayConfig, directDialer proxy.Dialer, hub *monitor.Hub) *Manager {
	m := &Manager{
		cfg:          cfg,
		directDialer: directDialer,
		hub:          hub,
	}
	m.publishStatus()
	return m
}

// UpdateConfig refreshes the stored V2Ray configuration.
func (m *Manager) UpdateConfig(cfg config.V2RayConfig) {
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	m.publishStatus()
}

// CorePID returns the OS PID of the running xray.exe child process (0 if stopped).
// Used by the transparent relay to hard-bypass Xray's own outbound traffic to the physical NIC.
func (m *Manager) CorePID() uint32 {
	return m.corePID.Load()
}

// ActiveServerIPs returns resolved IPv4 addresses of the currently running V2Ray node
// so Wintun never routes Xray's own transport packets back into the TUN adapter.
func (m *Manager) ActiveServerIPs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.activeIPs))
	copy(out, m.activeIPs)
	return out
}

// IsActiveServerIP reports whether ipStr matches a resolved IPv4 of the active V2Ray node.
func (m *Manager) IsActiveServerIP(ipStr string) bool {
	if ipStr == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ip := range m.activeIPs {
		if ip == ipStr {
			return true
		}
	}
	return false
}

// Running reports whether xray.exe is currently running.
func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

// ActiveNodeName returns the active V2Ray node name for UI display.
func (m *Manager) ActiveNodeName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeNode != nil {
		return m.activeNode.Name
	}
	return "V2Ray"
}

// FindCorePath locates xray.exe (or v2ray.exe) from custom path, executable dir, third_party, or PATH.
func FindCorePath(custom string) string {
	if strings.TrimSpace(custom) != "" {
		if _, err := os.Stat(custom); err == nil {
			return custom
		}
	}
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	wd, _ := os.Getwd()

	candidates := []string{
		filepath.Join(exeDir, "xray.exe"),
		filepath.Join(exeDir, "v2ray.exe"),
		filepath.Join(exeDir, "third_party", "xray", "xray.exe"),
		filepath.Join(wd, "xray.exe"),
		filepath.Join(wd, "dist", "xray.exe"),
		filepath.Join(wd, "third_party", "xray", "xray.exe"),
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	if p, err := exec.LookPath("xray.exe"); err == nil {
		return p
	}
	return ""
}

// Start launches xray.exe for the specified nodeID (or cfg.ActiveNodeID if nodeID == "").
func (m *Manager) Start(nodeID string) error {
	m.mu.Lock()
	cfg := m.cfg
	if nodeID == "" {
		nodeID = cfg.ActiveNodeID
	}
	var selected *config.V2RayNode
	for i := range cfg.Nodes {
		if cfg.Nodes[i].ID == nodeID {
			cp := cfg.Nodes[i]
			selected = &cp
			break
		}
	}
	if selected == nil && len(cfg.Nodes) > 0 && nodeID == "" {
		cp := cfg.Nodes[0]
		selected = &cp
	}
	m.mu.Unlock()

	if selected == nil {
		return errors.New("未找到可启动的 V2Ray 节点，请先导入或添加节点")
	}

	corePath := FindCorePath(cfg.CorePath)
	if corePath == "" {
		err := errors.New("未找到 xray.exe 内核，请将 xray.exe 放在程序同目录或在设置中指定路径")
		m.setError(err.Error())
		return err
	}

	// Stop existing process first
	_ = m.Stop()

	coreDir := filepath.Dir(corePath)
	hasGeo := fileExists(filepath.Join(coreDir, "geoip.dat")) && fileExists(filepath.Join(coreDir, "geosite.dat"))

	jsonBytes, err := GenerateXrayConfig(cfg, *selected, hasGeo)
	if err != nil {
		m.setError(err.Error())
		return err
	}

	cfgFile := filepath.Join(os.TempDir(), fmt.Sprintf("myproxifier-xray-%d.json", os.Getpid()))
	if err := os.WriteFile(cfgFile, jsonBytes, 0o600); err != nil {
		m.setError(err.Error())
		return fmt.Errorf("写入 Xray 临时配置失败: %w", err)
	}

	// Pre-resolve server IPv4s for anti-loop exclusion
	serverIPs := resolveIPv4s(selected.Address)

	cmd := exec.Command(corePath, "run", "-c", cfgFile)
	cmd.Dir = coreDir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		_ = os.Remove(cfgFile)
		m.setError(err.Error())
		return fmt.Errorf("启动 xray.exe 失败: %w", err)
	}

	now := time.Now()
	pid := uint32(cmd.Process.Pid)
	m.corePID.Store(pid)

	m.mu.Lock()
	m.cmd = cmd
	m.running = true
	m.activeNode = selected
	m.activeIPs = serverIPs
	m.configFile = cfgFile
	m.lastError = ""
	m.startedAt = &now
	m.mu.Unlock()
	m.publishStatus()

	m.log("info", "V2Ray 核心已启动 (PID %d) -> 节点 [%s] (%s %s:%d)，本地 SOCKS5: %s / HTTP: %s",
		pid, selected.Name, strings.ToUpper(selected.Protocol), selected.Address, selected.Port,
		cfg.LocalSocksAddr, cfg.LocalHTTPAddr)

	go m.pipeLogs(stdout, "info")
	go m.pipeLogs(stderr, "warn")
	go m.waitProcess(cmd, cfgFile)

	// Wait briefly to confirm local SOCKS5 port opens cleanly
	socksAddr := defaultStr(cfg.LocalSocksAddr, "127.0.0.1:10808")
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !m.Running() {
			m.mu.Lock()
			le := m.lastError
			m.mu.Unlock()
			if le == "" {
				le = "xray.exe 启动后立即退出，请检查节点配置与日志"
			}
			return errors.New(le)
		}
		c, derr := net.DialTimeout("tcp", socksAddr, 150*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

// Stop terminates the running xray.exe process cleanly.
func (m *Manager) Stop() error {
	m.mu.Lock()
	cmd := m.cmd
	cfgFile := m.configFile
	wasRunning := m.running
	m.cmd = nil
	m.running = false
	m.activeIPs = nil
	m.startedAt = nil
	m.mu.Unlock()

	m.corePID.Store(0)
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if cfgFile != "" {
		_ = os.Remove(cfgFile)
	}
	m.publishStatus()
	if wasRunning {
		m.log("info", "V2Ray 核心已停止")
	}
	return nil
}

// DialContext connects to target addr through the managed Xray local SOCKS5 inbound.
func (m *Manager) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	m.mu.Lock()
	running := m.running
	socksAddr := defaultStr(m.cfg.LocalSocksAddr, "127.0.0.1:10808")
	m.mu.Unlock()

	if !running {
		return nil, errors.New("V2Ray 核心未运行，请先在 V2Ray 页面启动一个节点")
	}
	// Always dial loopback locally even when AllowLAN binds inbound to 0.0.0.0.
	if h, p, err := net.SplitHostPort(socksAddr); err == nil && (h == "0.0.0.0" || h == "") {
		socksAddr = net.JoinHostPort("127.0.0.1", p)
	}
	// Dial loopback directly (never bind loopback to physical NIC).
	d := &proxy.SOCKS5Dialer{
		ProxyAddr: socksAddr,
		Base:      proxy.NewDirectDialer(10 * time.Second),
		Timeout:   15 * time.Second,
	}
	return d.DialContext(ctx, network, addr)
}

// TestNodeLatency measures real TCP connect latency to a V2Ray node's server endpoint.
func (m *Manager) TestNodeLatency(ctx context.Context, node config.V2RayNode) proxy.CheckResult {
	if node.Address == "" || node.Port <= 0 {
		return proxy.CheckResult{OK: false, Error: "节点地址或端口无效"}
	}
	target := net.JoinHostPort(node.Address, strconv.Itoa(node.Port))
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	base := m.directDialer
	if base == nil {
		base = proxy.NewDirectDialer(5 * time.Second)
	}
	start := time.Now()
	conn, err := base.DialContext(cctx, "tcp", target)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return proxy.CheckResult{
			OK:        false,
			LatencyMs: -1,
			Target:    target,
			Error:     err.Error(),
		}
	}
	_ = conn.Close()
	return proxy.CheckResult{
		OK:        true,
		LatencyMs: latency,
		Target:    target,
		Message:   fmt.Sprintf("%s TCP 连通 (%dms)", node.Name, latency),
	}
}

// ProbeActiveHealth checks real HTTP 204 reachability through the currently running Xray SOCKS5 inbound.
func (m *Manager) ProbeActiveHealth(ctx context.Context, testURL string) proxy.CheckResult {
	if !m.Running() {
		return proxy.CheckResult{OK: false, LatencyMs: -1, Error: "V2Ray 核心未运行"}
	}
	if strings.TrimSpace(testURL) == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return httpProbeViaDialer(cctx, m, testURL)
}

// TestNodeRealLatency spawns a short-lived ephemeral xray.exe on a free loopback port,
// routes an HTTP 204 request (e.g. https://www.gstatic.com/generate_204) through node,
// measures real end-to-end latency, and immediately tears down the temporary process.
func (m *Manager) TestNodeRealLatency(ctx context.Context, node config.V2RayNode, testURL string) proxy.CheckResult {
	if strings.TrimSpace(testURL) == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	m.mu.Lock()
	customCore := m.cfg.CorePath
	m.mu.Unlock()

	corePath := FindCorePath(customCore)
	if corePath == "" {
		return proxy.CheckResult{OK: false, LatencyMs: -1, Target: testURL, Error: "未找到 xray.exe 核心"}
	}

	port, err := pickFreeLoopbackPort()
	if err != nil {
		return proxy.CheckResult{OK: false, LatencyMs: -1, Target: testURL, Error: fmt.Sprintf("分配临时测速端口失败: %v", err)}
	}
	socksAddr := fmt.Sprintf("127.0.0.1:%d", port)
	tmpCfg := config.V2RayConfig{
		LocalSocksAddr: socksAddr,
		LocalHTTPAddr:  "",
		BypassCN:       false,
	}
	cfgBytes, err := GenerateXrayConfig(tmpCfg, node, false)
	if err != nil {
		return proxy.CheckResult{OK: false, LatencyMs: -1, Target: testURL, Error: fmt.Sprintf("生成测速配置失败: %v", err)}
	}
	tmpFile, err := os.CreateTemp("", "myproxifier-realping-*.json")
	if err != nil {
		return proxy.CheckResult{OK: false, LatencyMs: -1, Target: testURL, Error: err.Error()}
	}
	cfgPath := tmpFile.Name()
	_, _ = tmpFile.Write(cfgBytes)
	_ = tmpFile.Close()
	defer os.Remove(cfgPath)

	cmd := exec.Command(corePath, "run", "-c", cfgPath)
	cmd.Dir = filepath.Dir(corePath)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return proxy.CheckResult{OK: false, LatencyMs: -1, Target: testURL, Error: fmt.Sprintf("启动临时 Xray 测速失败: %v", err)}
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	// Wait up to 2.5s for the ephemeral SOCKS5 listener to bind
	ready := false
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return proxy.CheckResult{OK: false, LatencyMs: -1, Target: testURL, Error: "测速已取消"}
		}
		if c, derr := net.DialTimeout("tcp", socksAddr, 120*time.Millisecond); derr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !ready {
		return proxy.CheckResult{OK: false, LatencyMs: -1, Target: testURL, Error: "临时 Xray 测速实例启动超时"}
	}

	s5 := &proxy.SOCKS5Dialer{
		ProxyAddr: socksAddr,
		Base:      proxy.NewDirectDialer(8 * time.Second),
		Timeout:   8 * time.Second,
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	res := httpProbeViaDialer(cctx, s5, testURL)
	if res.OK {
		res.Message = fmt.Sprintf("%s 真连接 %dms", node.Name, res.LatencyMs)
	}
	return res
}

func httpProbeViaDialer(ctx context.Context, d proxy.Dialer, testURL string) proxy.CheckResult {
	tr := &http.Transport{
		DialContext:         d.DialContext,
		TLSHandshakeTimeout: 6 * time.Second,
		DisableKeepAlives:   true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return proxy.CheckResult{OK: false, LatencyMs: -1, Target: testURL, Error: err.Error()}
	}
	req.Header.Set("User-Agent", "MyProxifier-RealPing")
	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return proxy.CheckResult{OK: false, LatencyMs: -1, Target: testURL, Error: err.Error()}
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return proxy.CheckResult{
			OK:        true,
			LatencyMs: latency,
			Target:    testURL,
			Message:   fmt.Sprintf("HTTP %d (%dms)", resp.StatusCode, latency),
		}
	}
	return proxy.CheckResult{
		OK:        false,
		LatencyMs: latency,
		Target:    testURL,
		Error:     fmt.Sprintf("HTTP 状态码异常: %d", resp.StatusCode),
	}
}

func pickFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(portStr)
}

func (m *Manager) waitProcess(cmd *exec.Cmd, cfgFile string) {
	err := cmd.Wait()
	_ = os.Remove(cfgFile)

	m.mu.Lock()
	if m.cmd != cmd {
		m.mu.Unlock()
		return
	}
	m.cmd = nil
	m.running = false
	m.startedAt = nil
	if err != nil {
		m.lastError = fmt.Sprintf("xray.exe 异常退出: %v", err)
	}
	m.mu.Unlock()
	m.corePID.Store(0)
	m.publishStatus()
	if err != nil {
		m.log("error", "V2Ray 核心进程退出: %v", err)
	}
}

func (m *Manager) pipeLogs(r io.Reader, defaultLevel string) {
	if r == nil {
		return
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		lvl := defaultLevel
		lower := strings.ToLower(line)
		if strings.Contains(lower, "failed") || strings.Contains(lower, "error") {
			lvl = "error"
		}
		m.log(lvl, "[xray] %s", line)
	}
}

func (m *Manager) setError(msg string) {
	m.mu.Lock()
	m.lastError = msg
	m.mu.Unlock()
	m.publishStatus()
}

func (m *Manager) publishStatus() {
	if m.hub == nil {
		return
	}
	m.mu.Lock()
	st := monitor.V2RayStatus{
		Running:        m.running,
		CoreFound:      FindCorePath(m.cfg.CorePath) != "",
		CorePath:       FindCorePath(m.cfg.CorePath),
		PID:            m.corePID.Load(),
		LocalSocksAddr: m.cfg.LocalSocksAddr,
		LocalHTTPAddr:  m.cfg.LocalHTTPAddr,
		LastError:      m.lastError,
	}
	if m.activeNode != nil {
		st.ActiveNodeID = m.activeNode.ID
		st.ActiveNodeName = m.activeNode.Name
		st.ActiveProtocol = m.activeNode.Protocol
		st.ActiveEndpoint = fmt.Sprintf("%s:%d", m.activeNode.Address, m.activeNode.Port)
	}
	if m.startedAt != nil {
		cp := *m.startedAt
		st.StartedAt = &cp
	}
	m.mu.Unlock()
	m.hub.SetV2RayStatus(st)
}

func (m *Manager) log(level, format string, args ...interface{}) {
	if m.hub != nil {
		m.hub.Log(level, "v2ray", format, args...)
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func resolveIPv4s(host string) []string {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return []string{v4.String()}
		}
		return nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	var out []string
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	return out
}
