package app

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"myproxifier/internal/autostart"
	"myproxifier/internal/config"
	"myproxifier/internal/dns"
	"myproxifier/internal/interceptor"
	"myproxifier/internal/monitor"
	"myproxifier/internal/proxy"
	"myproxifier/internal/relay"
	"myproxifier/internal/rules"
	"myproxifier/internal/sysproxy"
	"myproxifier/internal/tunnel"
	"myproxifier/internal/updater"
	"myproxifier/internal/v2ray"
)

const AppVersion = "2.0.0"

// ImportNodesResult summarizes how many V2Ray nodes were imported.
type ImportNodesResult struct {
	Added   int            `json:"added"`
	Profile config.Profile `json:"profile"`
}

// ImportTunnelsResult summarizes how many SSH tunnels were imported from ~/.ssh/config.
type ImportTunnelsResult struct {
	Added   int            `json:"added"`
	Profile config.Profile `json:"profile"`
}

// SystemInfo summarizes runtime privileges and environment readiness.
type SystemInfo struct {
	Version          string `json:"version"`
	IsAdmin          bool   `json:"isAdmin"`
	WintunFound      bool   `json:"wintunFound"`
	XrayFound        bool   `json:"xrayFound"`
	AutoStartEnabled bool   `json:"autoStartEnabled"`
	SystemProxyMode  string `json:"systemProxyMode"`
	ProfilePath      string `json:"profilePath"`
	Intercepting     bool   `json:"intercepting"`
}

// Service coordinates all backend subsystems and exposes methods to Wails & HTTP API.
type Service struct {
	mu           sync.Mutex
	wailsCtx     context.Context
	runCtx       context.Context
	runCancel    context.CancelFunc
	store        *config.Store
	hub          *monitor.Hub
	ruleEngine   *rules.Engine
	directDialer *proxy.DirectDialer
	tunnelMgr    *tunnel.Manager
	v2rayMgr     *v2ray.Manager
	dnsCache     *dns.Cache
	fakeIPs      *dns.FakeIPPool
	handler       *relay.Handler
	interceptor   *interceptor.WintunInterceptor
	wailsMode     bool
	eventSub      chan monitor.Event
	quitHandler   func()
	showHandler   func()
	startedHidden bool
	updating      bool
}

// NewService wires up every subsystem using the YAML profile at profilePath.
func NewService(profilePath string) (*Service, error) {
	store, err := config.NewStore(profilePath)
	if err != nil {
		return nil, fmt.Errorf("初始化配置失败: %w", err)
	}
	profile := store.Get()
	hub := monitor.NewHub()
	ruleEngine := rules.NewEngine(profile.Rules)
	directDialer := proxy.NewDirectDialer(15 * time.Second)
	dnsCache := dns.NewCache()
	fakeIPs := dns.NewFakeIPPool(profile.General.FakeIPCIDR)

	s := &Service{
		store:        store,
		hub:          hub,
		ruleEngine:   ruleEngine,
		directDialer: directDialer,
		dnsCache:     dnsCache,
		fakeIPs:      fakeIPs,
	}

	s.tunnelMgr = tunnel.NewManager(directDialer, hub, func(tunnelID, fingerprint string) {
		_, _ = store.Update(func(p *config.Profile) error {
			for i := range p.Tunnels {
				if p.Tunnels[i].ID == tunnelID {
					p.Tunnels[i].KnownHostFingerprint = fingerprint
					break
				}
			}
			return nil
		})
	})

	s.v2rayMgr = v2ray.NewManager(profile.V2Ray, directDialer, hub)
	s.tunnelMgr.SetUpstreamResolver(func(upstreamType, upstreamID string) proxy.Dialer {
		switch upstreamType {
		case "v2ray":
			return s.v2rayMgr
		case "proxy":
			prof := s.store.Get()
			for _, px := range prof.Proxies {
				if px.ID == upstreamID {
					d, err := proxy.NewDialerFromConfig(px, s.directDialer)
					if err == nil {
						return d
					}
				}
			}
		case "tunnel":
			if upstreamID != "" {
				return &tunnelHopDialer{mgr: s.tunnelMgr, tunnelID: upstreamID}
			}
		}
		return nil
	})
	s.handler = relay.NewHandler(profile, ruleEngine, directDialer, s.tunnelMgr, s.v2rayMgr, dnsCache, fakeIPs, hub)
	s.interceptor = interceptor.NewWintunInterceptor(profile, s.handler, directDialer, hub)

	return s, nil
}

type tunnelHopDialer struct {
	mgr      *tunnel.Manager
	tunnelID string
}

func (d *tunnelHopDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.mgr.DialContext(ctx, d.tunnelID, network, addr)
}

// Hub returns the underlying monitoring hub.
func (s *Service) Hub() *monitor.Hub {
	return s.hub
}

// SetQuitHandler registers the callback used to cleanly exit the process during self-update.
func (s *Service) SetQuitHandler(fn func()) {
	s.mu.Lock()
	s.quitHandler = fn
	s.mu.Unlock()
}

// SetShowHandler registers the callback used to bring the main desktop window to the foreground.
func (s *Service) SetShowHandler(fn func()) {
	s.mu.Lock()
	s.showHandler = fn
	s.mu.Unlock()
}

// ShowWindow invokes the registered desktop show callback (used by single-instance wakeup).
func (s *Service) ShowWindow() {
	s.mu.Lock()
	fn := s.showHandler
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// SetStartedHidden records whether the app was launched with --minimized so updates preserve it.
func (s *Service) SetStartedHidden(hidden bool) {
	s.mu.Lock()
	s.startedHidden = hidden
	s.mu.Unlock()
}

// Startup initializes runtime background services (called by Wails or headless main).
func (s *Service) Startup(ctx context.Context, wailsMode bool) {
	runCtx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.wailsCtx = ctx
	s.runCtx = runCtx
	s.runCancel = cancel
	s.wailsMode = wailsMode
	s.mu.Unlock()

	profile := s.store.Get()
	s.hub.Log("info", "system", "MyProxifier v%s 已启动 (配置文件: %s)", AppVersion, s.store.Path())
	if !interceptor.IsAdmin() {
		s.hub.Log("warn", "system", "当前未以管理员身份运行：SSH 隧道（含本地 SOCKS5 端口）可正常使用，但开启系统级透明拦截需要管理员权限")
	}

	// Sync and optionally auto-connect SSH tunnels
	s.tunnelMgr.Sync(profile.Tunnels, profile.General.AutoStartTunnels)

	// Optionally auto-start V2Ray core if an active node is configured
	if profile.V2Ray.AutoStart && profile.V2Ray.ActiveNodeID != "" {
		if err := s.v2rayMgr.Start(profile.V2Ray.ActiveNodeID); err != nil {
			s.hub.Log("warn", "v2ray", "自动启动 V2Ray 核心失败: %v", err)
		}
	}

	// Optionally auto-start transparent interception
	if profile.General.AutoStartInterception {
		if err := s.StartInterception(); err != nil {
			s.hub.Log("error", "system", "自动启动透明拦截失败: %v", err)
		}
	}

	// Start background profile.yaml hot-reload watcher, failover monitor, sub scheduler & optional update check
	go s.watchProfileLoop(runCtx)
	go s.v2rayFailoverLoop(runCtx)
	go s.subAutoRefreshLoop(runCtx)
	go s.autoCheckUpdateOnce(runCtx)

	// Push live events to Wails frontend when running in desktop mode
	if wailsMode && ctx != nil {
		sub := s.hub.Subscribe()
		s.mu.Lock()
		s.eventSub = sub
		s.mu.Unlock()
		go func() {
			for {
				select {
				case <-runCtx.Done():
					return
				case ev, ok := <-sub:
					if !ok {
						return
					}
					wailsRuntime.EventsEmit(ctx, "monitor:"+ev.Type, ev.Payload)
				}
			}
		}()
	}
}

// Shutdown cleanly tears down interception, tunnels, and event streams.
func (s *Service) Shutdown(ctx context.Context) {
	s.mu.Lock()
	cancel := s.runCancel
	sub := s.eventSub
	s.eventSub = nil
	s.mu.Unlock()

	if sub != nil {
		s.hub.Unsubscribe(sub)
	}
	if cancel != nil {
		cancel()
	}
	_ = s.interceptor.Stop()
	if s.store.Get().General.SystemProxyMode != "" && s.store.Get().General.SystemProxyMode != sysproxy.ModeOff {
		_ = sysproxy.Apply(sysproxy.ModeOff, "", "")
	}
	_ = s.v2rayMgr.Stop()
	s.tunnelMgr.StopAll()
	s.hub.Close()
}

// GetSystemInfo returns environment status for the UI header & warnings.
func (s *Service) GetSystemInfo() SystemInfo {
	p := s.store.Get()
	return SystemInfo{
		Version:          AppVersion,
		IsAdmin:          interceptor.IsAdmin(),
		WintunFound:      hasWintunDLL(),
		XrayFound:        v2ray.FindCorePath(p.V2Ray.CorePath) != "",
		AutoStartEnabled: autostart.IsEnabled(),
		SystemProxyMode:  sysproxy.CurrentMode(),
		ProfilePath:      s.store.Path(),
		Intercepting:     s.interceptor.Running(),
	}
}

// IsAutoStartEnabled reports the live Windows Task Scheduler auto-start state.
func (s *Service) IsAutoStartEnabled() bool {
	return autostart.IsEnabled()
}

// SetAutoStart enables or disables launch on Windows logon via elevated Task Scheduler.
func (s *Service) SetAutoStart(enabled bool) (config.Profile, error) {
	if err := autostart.SetEnabled(enabled); err != nil {
		return config.Profile{}, err
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		prof.General.LaunchAtStartup = enabled
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	if enabled {
		s.hub.Log("info", "system", "已开启开机自启动（Windows 计划任务，登录时免 UAC 静默启动至系统托盘）")
	} else {
		s.hub.Log("info", "system", "已关闭开机自启动")
	}
	return p, nil
}

// StartInterception enables Wintun transparent interception.
func (s *Service) StartInterception() error {
	s.mu.Lock()
	ctx := s.runCtx
	s.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	s.interceptor.UpdateProfile(s.store.Get())
	return s.interceptor.Start(ctx)
}

// StopInterception disables Wintun transparent interception.
func (s *Service) StopInterception() error {
	return s.interceptor.Stop()
}

// ToggleInterception toggles transparent interception and returns the new state.
func (s *Service) ToggleInterception() (bool, error) {
	if s.interceptor.Running() {
		if err := s.StopInterception(); err != nil {
			return s.interceptor.Running(), err
		}
		return false, nil
	}
	if err := s.StartInterception(); err != nil {
		return false, err
	}
	return true, nil
}

// GetProfile returns the active configuration profile.
func (s *Service) GetProfile() config.Profile {
	return s.store.Get()
}

// UpdateGeneral saves general settings and applies runtime changes.
func (s *Service) UpdateGeneral(g config.GeneralConfig) (config.Profile, error) {
	if g.LaunchAtStartup != autostart.IsEnabled() {
		if err := autostart.SetEnabled(g.LaunchAtStartup); err != nil {
			return config.Profile{}, err
		}
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		prof.General = g
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	s.hub.Log("info", "system", "全局设置已保存")
	return p, nil
}

// SaveProxy adds or updates an upstream proxy server.
func (s *Service) SaveProxy(item config.ProxyConfig) (config.Profile, error) {
	if item.ID == "" {
		item.ID = "proxy-" + uuid.NewString()[:8]
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		for i := range prof.Proxies {
			if prof.Proxies[i].ID == item.ID {
				prof.Proxies[i] = item
				return nil
			}
		}
		prof.Proxies = append(prof.Proxies, item)
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	s.hub.Log("info", "proxy", "已保存代理服务器 [%s] (%s://%s:%d)", item.Name, item.Type, item.Host, item.Port)
	return p, nil
}

// DeleteProxy removes a proxy server by ID.
func (s *Service) DeleteProxy(id string) (config.Profile, error) {
	p, err := s.store.Update(func(prof *config.Profile) error {
		out := make([]config.ProxyConfig, 0, len(prof.Proxies))
		for _, item := range prof.Proxies {
			if item.ID != id {
				out = append(out, item)
			}
		}
		prof.Proxies = out
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	return p, nil
}

// TestProxy tests connectivity to targetHostPort through the specified proxy config.
func (s *Service) TestProxy(item config.ProxyConfig, targetHostPort string) proxy.CheckResult {
	return proxy.CheckProxy(context.Background(), item, s.directDialer, targetHostPort)
}

// SaveTunnel adds or updates an SSH tunnel configuration.
func (s *Service) SaveTunnel(item config.TunnelConfig) (config.Profile, error) {
	if item.ID == "" {
		item.ID = "tunnel-" + uuid.NewString()[:8]
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		for i := range prof.Tunnels {
			if prof.Tunnels[i].ID == item.ID {
				prof.Tunnels[i] = item
				return nil
			}
		}
		prof.Tunnels = append(prof.Tunnels, item)
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	s.hub.Log("info", "tunnel", "已保存 SSH 隧道 [%s] (%s@%s:%d)", item.Name, item.Username, item.Host, item.Port)
	return p, nil
}

// DeleteTunnel removes an SSH tunnel by ID and stops it if active.
func (s *Service) DeleteTunnel(id string) (config.Profile, error) {
	p, err := s.store.Update(func(prof *config.Profile) error {
		out := make([]config.TunnelConfig, 0, len(prof.Tunnels))
		for _, item := range prof.Tunnels {
			if item.ID != id {
				out = append(out, item)
			}
		}
		prof.Tunnels = out
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	return p, nil
}

// ConnectTunnel starts an SSH tunnel by ID.
func (s *Service) ConnectTunnel(id string) error {
	return s.tunnelMgr.Start(id)
}

// DisconnectTunnel stops an SSH tunnel by ID.
func (s *Service) DisconnectTunnel(id string) error {
	return s.tunnelMgr.Stop(id)
}

// TestTunnel verifies SSH connectivity and optional forwarding target.
func (s *Service) TestTunnel(item config.TunnelConfig, targetHostPort string) proxy.CheckResult {
	return s.tunnelMgr.TestTunnel(context.Background(), item, targetHostPort)
}

// ParseSSHCommand parses a raw `ssh -D ...` command string into TunnelConfig.
func (s *Service) ParseSSHCommand(cmd string) (config.TunnelConfig, error) {
	return tunnel.ParseSSHCommand(cmd, "")
}

// ImportSSHFile opens a native file dialog to pick a .ps1/.bat/.cmd/.sh file and parses its ssh configuration.
func (s *Service) ImportSSHFile() (config.TunnelConfig, error) {
	path, err := s.PickFile("选择 SSH 启动脚本 (.ps1 / .bat / .cmd / .sh)", "*.ps1;*.bat;*.cmd;*.sh;*.txt")
	if err != nil || path == "" {
		return config.TunnelConfig{}, err
	}
	return tunnel.ParseSSHFile(path)
}

// ImportOpenSSHConfig imports Host definitions from ~/.ssh/config (or a selected SSH config file).
func (s *Service) ImportOpenSSHConfig(customPath string) (ImportTunnelsResult, error) {
	parsed, err := tunnel.ParseOpenSSHConfigFile(customPath)
	if err != nil {
		return ImportTunnelsResult{}, err
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		existing := make(map[string]bool, len(prof.Tunnels))
		for _, t := range prof.Tunnels {
			existing[t.Name] = true
		}
		added := 0
		for _, item := range parsed {
			if existing[item.Name] {
				continue
			}
			item.ID = "tunnel-" + uuid.NewString()[:8]
			prof.Tunnels = append(prof.Tunnels, item)
			added++
		}
		if added == 0 {
			return fmt.Errorf("~/.ssh/config 中的所有 Host 条目均已存在")
		}
		return nil
	})
	if err != nil {
		return ImportTunnelsResult{}, err
	}
	s.applyProfile(p, false)
	s.hub.Log("info", "tunnel", "已从 OpenSSH config 导入 %d 条隧道配置", len(parsed))
	return ImportTunnelsResult{Added: len(parsed), Profile: p}, nil
}

// CheckTunnelPortConflicts checks whether any -D or -L local port of tunnelID is occupied by another process.
func (s *Service) CheckTunnelPortConflicts(tunnelID string) []tunnel.PortConflict {
	p := s.store.Get()
	for _, t := range p.Tunnels {
		if t.ID == tunnelID {
			return tunnel.CheckPortConflicts(t)
		}
	}
	return []tunnel.PortConflict{}
}

// StartTunnelGroup connects all enabled tunnels belonging to the specified group.
func (s *Service) StartTunnelGroup(group string) error {
	p := s.store.Get()
	count := 0
	for _, t := range p.Tunnels {
		if t.Enabled && t.Group == group {
			_ = s.tunnelMgr.Start(t.ID)
			count++
		}
	}
	if count == 0 {
		return fmt.Errorf("分组 %q 下没有已启用的隧道", group)
	}
	s.hub.Log("info", "tunnel", "已批量启动分组 [%s] 下的 %d 条 SSH 隧道", group, count)
	return nil
}

// StopTunnelGroup disconnects all tunnels belonging to the specified group.
func (s *Service) StopTunnelGroup(group string) error {
	p := s.store.Get()
	count := 0
	for _, t := range p.Tunnels {
		if t.Group == group {
			_ = s.tunnelMgr.Stop(t.ID)
			count++
		}
	}
	s.hub.Log("info", "tunnel", "已批量断开分组 [%s] 下的 %d 条 SSH 隧道", group, count)
	return nil
}

// PickFile opens a native Windows file picker via Wails runtime.
func (s *Service) PickFile(title string, pattern string) (string, error) {
	s.mu.Lock()
	ctx := s.wailsCtx
	wailsMode := s.wailsMode
	s.mu.Unlock()
	if !wailsMode || ctx == nil {
		return "", fmt.Errorf("当前非桌面窗口模式，请直接填写文件路径")
	}
	filters := []wailsRuntime.FileFilter{}
	if pattern != "" {
		filters = append(filters, wailsRuntime.FileFilter{
			DisplayName: title,
			Pattern:     pattern,
		})
	}
	filters = append(filters, wailsRuntime.FileFilter{
		DisplayName: "All Files (*.*)",
		Pattern:     "*.*",
	})
	return wailsRuntime.OpenFileDialog(ctx, wailsRuntime.OpenDialogOptions{
		Title:   title,
		Filters: filters,
	})
}

// SaveRule adds or updates a Proxification rule (insert above Default if new).
func (s *Service) SaveRule(item config.RuleConfig) (config.Profile, error) {
	if item.ID == "" {
		item.ID = "rule-" + uuid.NewString()[:8]
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		for i := range prof.Rules {
			if prof.Rules[i].ID == item.ID {
				prof.Rules[i] = item
				return nil
			}
		}
		// Insert new custom rule at the TOP of the priority list so it takes precedence
		// over built-in Localhost & LAN and Default rules.
		prof.Rules = append([]config.RuleConfig{item}, prof.Rules...)
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	s.hub.Log("info", "rule", "已保存规则 [%s] -> %s", item.Name, item.Action)
	return p, nil
}

// DeleteRule removes a non-default rule by ID.
func (s *Service) DeleteRule(id string) (config.Profile, error) {
	p, err := s.store.Update(func(prof *config.Profile) error {
		out := make([]config.RuleConfig, 0, len(prof.Rules))
		for _, r := range prof.Rules {
			if r.ID == id && !r.IsDefault {
				continue
			}
			out = append(out, r)
		}
		prof.Rules = out
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	return p, nil
}

// ReorderRules updates rule priority order by slice of rule IDs (Default stays last).
func (s *Service) ReorderRules(ids []string) (config.Profile, error) {
	p, err := s.store.Update(func(prof *config.Profile) error {
		byID := make(map[string]config.RuleConfig, len(prof.Rules))
		for _, r := range prof.Rules {
			byID[r.ID] = r
		}
		seen := make(map[string]bool, len(ids))
		ordered := make([]config.RuleConfig, 0, len(prof.Rules))
		for _, id := range ids {
			if r, ok := byID[id]; ok && !r.IsDefault && !seen[id] {
				ordered = append(ordered, r)
				seen[id] = true
			}
		}
		for _, r := range prof.Rules {
			if !seen[r.ID] {
				ordered = append(ordered, r)
			}
		}
		prof.Rules = ordered
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	return p, nil
}

// ExportProfileYAML returns the profile serialized as YAML.
func (s *Service) ExportProfileYAML(includeSecrets bool) (string, error) {
	b, err := s.store.ExportYAML(includeSecrets)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ExportProfileDialog opens a Save File dialog and exports YAML to disk.
func (s *Service) ExportProfileDialog(includeSecrets bool) (string, error) {
	s.mu.Lock()
	ctx := s.wailsCtx
	wailsMode := s.wailsMode
	s.mu.Unlock()
	if !wailsMode || ctx == nil {
		return "", fmt.Errorf("非桌面模式不支持文件保存对话框")
	}
	target, err := wailsRuntime.SaveFileDialog(ctx, wailsRuntime.SaveDialogOptions{
		Title:           "导出配置文件",
		DefaultFilename: "myproxifier-profile.yaml",
		Filters: []wailsRuntime.FileFilter{
			{DisplayName: "YAML Profile (*.yaml;*.yml)", Pattern: "*.yaml;*.yml"},
		},
	})
	if err != nil || target == "" {
		return "", err
	}
	b, err := s.store.ExportYAML(includeSecrets)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(target, b, 0o600); err != nil {
		return "", err
	}
	s.hub.Log("info", "system", "配置已导出至: %s", target)
	return target, nil
}

// ImportProfileYAML imports a profile from YAML string.
func (s *Service) ImportProfileYAML(yamlText string) (config.Profile, error) {
	p, err := s.store.ImportYAML([]byte(yamlText))
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, p.General.AutoStartTunnels)
	s.hub.Log("info", "system", "已导入并应用新配置文件")
	return p, nil
}

// ImportProfileDialog opens a file picker to import a YAML profile.
func (s *Service) ImportProfileDialog() (config.Profile, error) {
	path, err := s.PickFile("导入 YAML 配置文件", "*.yaml;*.yml")
	if err != nil || path == "" {
		return s.GetProfile(), err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return config.Profile{}, err
	}
	return s.ImportProfileYAML(string(b))
}

// GetSnapshot returns the current monitoring snapshot.
func (s *Service) GetSnapshot() monitor.Snapshot {
	return s.hub.Snapshot()
}

// GetLogs returns recent log entries.
func (s *Service) GetLogs(limit int) []monitor.LogEntry {
	return s.hub.GetLogs(limit)
}

// ClearLogs clears the log buffer.
func (s *Service) ClearLogs() {
	s.hub.ClearLogs()
}

// KillConnection terminates an active connection.
func (s *Service) KillConnection(id int64) bool {
	return s.hub.KillConnection(id)
}

// ClearConnectionHistory removes closed connections from the list.
func (s *Service) ClearConnectionHistory() {
	s.hub.ClearHistory()
}

// --- V2Ray / Xray Management ---

// SaveV2RaySettings updates V2Ray global core settings (preserving nodes & subscriptions).
func (s *Service) SaveV2RaySettings(autoStart bool, corePath, localSocksAddr, localHTTPAddr string, bypassCN bool) (config.Profile, error) {
	p, err := s.store.Update(func(prof *config.Profile) error {
		prof.V2Ray.AutoStart = autoStart
		prof.V2Ray.CorePath = corePath
		prof.V2Ray.LocalSocksAddr = localSocksAddr
		prof.V2Ray.LocalHTTPAddr = localHTTPAddr
		prof.V2Ray.BypassCN = bypassCN
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.v2rayMgr.UpdateConfig(p.V2Ray)
	if s.v2rayMgr.Running() && p.V2Ray.ActiveNodeID != "" {
		_ = s.v2rayMgr.Start(p.V2Ray.ActiveNodeID)
	}
	s.hub.Log("info", "v2ray", "V2Ray 核心设置已保存")
	return p, nil
}

// SaveV2RayFailoverSettings configures automatic health probing and failover for V2Ray nodes.
func (s *Service) SaveV2RayFailoverSettings(autoFailover bool, intervalSec int, testURL string) (config.Profile, error) {
	if intervalSec < 15 {
		intervalSec = 15
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		prof.V2Ray.AutoFailover = autoFailover
		prof.V2Ray.FailoverIntervalSec = intervalSec
		prof.V2Ray.LatencyTestURL = testURL
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.v2rayMgr.UpdateConfig(p.V2Ray)
	if autoFailover {
		s.hub.Log("info", "v2ray", "已开启 V2Ray 自动故障转移（每 %ds 探测 %s）", intervalSec, p.V2Ray.LatencyTestURL)
	} else {
		s.hub.Log("info", "v2ray", "已关闭 V2Ray 自动故障转移")
	}
	return p, nil
}

// SaveV2RayNode adds or updates a V2Ray node.
func (s *Service) SaveV2RayNode(node config.V2RayNode) (config.Profile, error) {
	if node.ID == "" {
		node.ID = "v2-" + uuid.NewString()[:8]
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		for i := range prof.V2Ray.Nodes {
			if prof.V2Ray.Nodes[i].ID == node.ID {
				prof.V2Ray.Nodes[i] = node
				return nil
			}
		}
		prof.V2Ray.Nodes = append(prof.V2Ray.Nodes, node)
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	if s.v2rayMgr.Running() && p.V2Ray.ActiveNodeID == node.ID {
		_ = s.v2rayMgr.Start(node.ID)
	}
	s.hub.Log("info", "v2ray", "已保存 V2Ray 节点 [%s] (%s %s:%d)", node.Name, node.Protocol, node.Address, node.Port)
	return p, nil
}

// DeleteV2RayNode removes a V2Ray node by ID.
func (s *Service) DeleteV2RayNode(id string) (config.Profile, error) {
	p, err := s.store.Update(func(prof *config.Profile) error {
		out := make([]config.V2RayNode, 0, len(prof.V2Ray.Nodes))
		for _, n := range prof.V2Ray.Nodes {
			if n.ID != id {
				out = append(out, n)
			}
		}
		prof.V2Ray.Nodes = out
		if prof.V2Ray.ActiveNodeID == id {
			prof.V2Ray.ActiveNodeID = ""
		}
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	if p.V2Ray.ActiveNodeID == "" && s.v2rayMgr.Running() {
		_ = s.v2rayMgr.Stop()
	}
	s.applyProfile(p, false)
	return p, nil
}

// ImportV2RayLinks parses share URIs (vmess/vless/trojan/ss), Base64 text, Clash YAML, or Xray JSON and appends nodes.
func (s *Service) ImportV2RayLinks(raw string) (ImportNodesResult, error) {
	nodes, err := v2ray.ParseShareLinks(raw)
	if err != nil {
		if cNodes, cerr := v2ray.ParseClashYAML([]byte(raw)); cerr == nil {
			nodes = cNodes
		} else if jNodes, jerr := v2ray.ParseXrayJSON([]byte(raw)); jerr == nil {
			nodes = jNodes
		} else {
			return ImportNodesResult{}, err
		}
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		prof.V2Ray.Nodes = append(prof.V2Ray.Nodes, nodes...)
		if prof.V2Ray.ActiveNodeID == "" && len(nodes) > 0 {
			prof.V2Ray.ActiveNodeID = nodes[0].ID
		}
		return nil
	})
	if err != nil {
		return ImportNodesResult{}, err
	}
	s.applyProfile(p, false)
	s.hub.Log("info", "v2ray", "成功导入 %d 个 V2Ray 节点", len(nodes))
	return ImportNodesResult{Added: len(nodes), Profile: p}, nil
}

// ImportV2RayFile opens a native file dialog to import share links (.txt) or Xray config (.json).
func (s *Service) ImportV2RayFile() (ImportNodesResult, error) {
	path, err := s.PickFile("导入 V2Ray 分享链接 (.txt) 或 Xray 配置 (.json)", "*.txt;*.json;*.yaml")
	if err != nil || path == "" {
		return ImportNodesResult{Profile: s.GetProfile()}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ImportNodesResult{}, err
	}
	return s.ImportV2RayLinks(string(data))
}

// ExportV2RayLinks exports a single node (or all nodes when nodeID == "") as standard share links.
func (s *Service) ExportV2RayLinks(nodeID string) (string, error) {
	p := s.store.Get()
	var lines []string
	for _, n := range p.V2Ray.Nodes {
		if nodeID != "" && n.ID != nodeID {
			continue
		}
		if uri, err := v2ray.ExportShareLink(n); err == nil {
			lines = append(lines, uri)
		}
	}
	if len(lines) == 0 {
		return "", fmt.Errorf("没有可导出为分享链接的节点")
	}
	out := ""
	for i, l := range lines {
		if i > 0 {
			out += "\n"
		}
		out += l
	}
	return out, nil
}

// SaveV2RaySubscription adds or updates a subscription entry.
func (s *Service) SaveV2RaySubscription(sub config.V2RaySubscription) (config.Profile, error) {
	if sub.ID == "" {
		sub.ID = "sub-" + uuid.NewString()[:8]
	}
	p, err := s.store.Update(func(prof *config.Profile) error {
		for i := range prof.V2Ray.Subscriptions {
			if prof.V2Ray.Subscriptions[i].ID == sub.ID {
				prof.V2Ray.Subscriptions[i] = sub
				return nil
			}
		}
		prof.V2Ray.Subscriptions = append(prof.V2Ray.Subscriptions, sub)
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.v2rayMgr.UpdateConfig(p.V2Ray)
	return p, nil
}

// DeleteV2RaySubscription deletes a subscription and optionally its imported nodes.
func (s *Service) DeleteV2RaySubscription(id string) (config.Profile, error) {
	p, err := s.store.Update(func(prof *config.Profile) error {
		subs := make([]config.V2RaySubscription, 0, len(prof.V2Ray.Subscriptions))
		for _, sub := range prof.V2Ray.Subscriptions {
			if sub.ID != id {
				subs = append(subs, sub)
			}
		}
		prof.V2Ray.Subscriptions = subs
		nodes := make([]config.V2RayNode, 0, len(prof.V2Ray.Nodes))
		for _, n := range prof.V2Ray.Nodes {
			if n.SubID != id {
				nodes = append(nodes, n)
			}
		}
		prof.V2Ray.Nodes = nodes
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.applyProfile(p, false)
	return p, nil
}

// RefreshV2RaySubscription fetches the remote subscription feed and replaces its nodes.
func (s *Service) RefreshV2RaySubscription(id string) (ImportNodesResult, error) {
	p := s.store.Get()
	var target *config.V2RaySubscription
	for i := range p.V2Ray.Subscriptions {
		if p.V2Ray.Subscriptions[i].ID == id {
			cp := p.V2Ray.Subscriptions[i]
			target = &cp
			break
		}
	}
	if target == nil {
		return ImportNodesResult{}, fmt.Errorf("未找到订阅 %q", id)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Try direct fetch first; if V2Ray is running and direct fails, retry through V2Ray!
	nodes, err := v2ray.FetchSubscription(ctx, target.URL, s.directDialer)
	if err != nil && s.v2rayMgr.Running() {
		nodes, err = v2ray.FetchSubscription(ctx, target.URL, s.v2rayMgr)
	}
	if err != nil {
		s.hub.Log("error", "v2ray", "更新订阅 [%s] 失败: %v", target.Name, err)
		return ImportNodesResult{}, err
	}
	nodes = filterAndDedupNodes(nodes, target.FilterExclude)
	for i := range nodes {
		nodes[i].SubID = target.ID
	}

	nowStr := time.Now().Format("2006-01-02 15:04:05")
	updated, err := s.store.Update(func(prof *config.Profile) error {
		kept := make([]config.V2RayNode, 0, len(prof.V2Ray.Nodes)+len(nodes))
		for _, n := range prof.V2Ray.Nodes {
			if n.SubID != target.ID {
				kept = append(kept, n)
			}
		}
		kept = append(kept, nodes...)
		prof.V2Ray.Nodes = kept
		for i := range prof.V2Ray.Subscriptions {
			if prof.V2Ray.Subscriptions[i].ID == target.ID {
				prof.V2Ray.Subscriptions[i].UpdatedAt = nowStr
				prof.V2Ray.Subscriptions[i].NodeCount = len(nodes)
				break
			}
		}
		if prof.V2Ray.ActiveNodeID == "" && len(nodes) > 0 {
			prof.V2Ray.ActiveNodeID = nodes[0].ID
		}
		return nil
	})
	if err != nil {
		return ImportNodesResult{}, err
	}
	s.applyProfile(updated, false)
	s.hub.Log("info", "v2ray", "订阅 [%s] 更新完成，获取 %d 个节点", target.Name, len(nodes))
	return ImportNodesResult{Added: len(nodes), Profile: updated}, nil
}

// StartV2Ray activates the specified node (or current ActiveNodeID) and launches xray.exe.
func (s *Service) StartV2Ray(nodeID string) (config.Profile, error) {
	if nodeID != "" {
		p, err := s.store.Update(func(prof *config.Profile) error {
			prof.V2Ray.ActiveNodeID = nodeID
			return nil
		})
		if err != nil {
			return config.Profile{}, err
		}
		s.v2rayMgr.UpdateConfig(p.V2Ray)
	}
	if err := s.v2rayMgr.Start(nodeID); err != nil {
		return s.GetProfile(), err
	}
	return s.GetProfile(), nil
}

// GetRoutingPreset returns the current high-level routing mode:
// "bypass_cn" | "global_v2ray" | "rules_only" | "direct".
func (s *Service) GetRoutingPreset() string {
	p := s.store.Get()
	if p.General.RouteMode == config.RouteModeRules {
		return "rules_only"
	}
	defaultAction := config.ActionDirect
	for _, r := range p.Rules {
		if r.IsDefault {
			defaultAction = r.Action
			break
		}
	}
	if defaultAction == config.ActionV2Ray {
		if p.V2Ray.BypassCN {
			return "bypass_cn"
		}
		return "global_v2ray"
	}
	return "direct"
}

// ApplyRoutingPreset switches between v2rayN-style routing presets in one click
// (invoked from either the UI topbar or the Windows system tray right-click menu).
func (s *Service) ApplyRoutingPreset(preset string) (config.Profile, error) {
	prevBypass := s.store.Get().V2Ray.BypassCN

	p, err := s.store.Update(func(prof *config.Profile) error {
		switch preset {
		case "bypass_cn":
			prof.General.RouteMode = config.RouteModeGlobal
			prof.V2Ray.BypassCN = true
			setDefaultRuleAction(prof, config.ActionV2Ray)
			enableLocalDirectRule(prof, true)
		case "global_v2ray":
			prof.General.RouteMode = config.RouteModeGlobal
			prof.V2Ray.BypassCN = false
			setDefaultRuleAction(prof, config.ActionV2Ray)
			enableLocalDirectRule(prof, true)
		case "rules_only":
			prof.General.RouteMode = config.RouteModeRules
			setDefaultRuleAction(prof, config.ActionDirect)
		case "direct":
			prof.General.RouteMode = config.RouteModeGlobal
			setDefaultRuleAction(prof, config.ActionDirect)
		default:
			return fmt.Errorf("未知的路由模式: %q", preset)
		}
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}

	s.applyProfile(p, false)

	// If switching to a V2Ray routing mode, ensure Xray is started (or restarted if bypass_cn changed)
	if preset == "bypass_cn" || preset == "global_v2ray" {
		nodeID := p.V2Ray.ActiveNodeID
		if nodeID == "" && len(p.V2Ray.Nodes) > 0 {
			nodeID = p.V2Ray.Nodes[0].ID
		}
		if nodeID != "" && (!s.v2rayMgr.Running() || prevBypass != p.V2Ray.BypassCN) {
			if err := s.v2rayMgr.Start(nodeID); err != nil {
				s.hub.Log("warn", "v2ray", "切换路由模式时启动 V2Ray 失败: %v", err)
			}
		}
	}

	labels := map[string]string{
		"bypass_cn":    "绕过大陆 (V2Ray + 公司内网)",
		"global_v2ray": "全局代理 (V2Ray 全部流量)",
		"rules_only":   "仅规则模式 (精准 /32 路由)",
		"direct":       "全局直连 (仅监控)",
	}
	s.hub.Log("info", "rule", "路由模式已切换为: %s", labels[preset])
	return p, nil
}

// RefreshAllV2RaySubscriptions updates every enabled V2Ray subscription.
func (s *Service) RefreshAllV2RaySubscriptions() (int, error) {
	p := s.store.Get()
	total := 0
	var lastErr error
	for _, sub := range p.V2Ray.Subscriptions {
		if !sub.Enabled {
			continue
		}
		res, err := s.RefreshV2RaySubscription(sub.ID)
		if err != nil {
			lastErr = err
			continue
		}
		total += res.Added
	}
	return total, lastErr
}

// GetTerminalProxyCommand returns a shell snippet to configure HTTP/HTTPS proxy in cmd/PowerShell.
func (s *Service) GetTerminalProxyCommand() string {
	p := s.store.Get()
	httpAddr := p.V2Ray.LocalHTTPAddr
	if httpAddr == "" {
		httpAddr = "127.0.0.1:10809"
	}
	return fmt.Sprintf("set HTTP_PROXY=http://%s && set HTTPS_PROXY=http://%s", httpAddr, httpAddr)
}

func setDefaultRuleAction(prof *config.Profile, action string) {
	for i := range prof.Rules {
		if prof.Rules[i].IsDefault {
			prof.Rules[i].Action = action
			prof.Rules[i].TargetID = ""
			return
		}
	}
}

func enableLocalDirectRule(prof *config.Profile, enabled bool) {
	for i := range prof.Rules {
		if prof.Rules[i].ID == "rule-local-direct" {
			prof.Rules[i].Enabled = enabled
			return
		}
	}
}

// StopV2Ray stops the managed xray.exe core process.
func (s *Service) StopV2Ray() error {
	return s.v2rayMgr.Stop()
}

// TestV2RayNode tests TCP connect latency for a single V2Ray node.
func (s *Service) TestV2RayNode(id string) proxy.CheckResult {
	p := s.store.Get()
	for _, n := range p.V2Ray.Nodes {
		if n.ID == id {
			return s.v2rayMgr.TestNodeLatency(context.Background(), n)
		}
	}
	return proxy.CheckResult{OK: false, Error: "未找到节点"}
}

// TestAllV2RayNodes concurrently measures TCP latency for every configured V2Ray node.
func (s *Service) TestAllV2RayNodes() map[string]proxy.CheckResult {
	p := s.store.Get()
	results := make(map[string]proxy.CheckResult, len(p.V2Ray.Nodes))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 12)

	for _, n := range p.V2Ray.Nodes {
		wg.Add(1)
		sem <- struct{}{}
		go func(node config.V2RayNode) {
			defer wg.Done()
			defer func() { <-sem }()
			res := s.v2rayMgr.TestNodeLatency(context.Background(), node)
			mu.Lock()
			results[node.ID] = res
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	return results
}

// TestV2RayNodeReal runs an end-to-end HTTP 204 latency probe through an ephemeral xray.exe for one node.
func (s *Service) TestV2RayNodeReal(id string) proxy.CheckResult {
	p := s.store.Get()
	for _, n := range p.V2Ray.Nodes {
		if n.ID == id {
			return s.v2rayMgr.TestNodeRealLatency(context.Background(), n, p.V2Ray.LatencyTestURL)
		}
	}
	return proxy.CheckResult{OK: false, Error: "未找到节点"}
}

// TestAllV2RayNodesReal measures real HTTP 204 proxy latency across all nodes (concurrency capped at 4).
func (s *Service) TestAllV2RayNodesReal() map[string]proxy.CheckResult {
	p := s.store.Get()
	results := make(map[string]proxy.CheckResult, len(p.V2Ray.Nodes))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)

	for _, n := range p.V2Ray.Nodes {
		wg.Add(1)
		sem <- struct{}{}
		go func(node config.V2RayNode) {
			defer wg.Done()
			defer func() { <-sem }()
			res := s.v2rayMgr.TestNodeRealLatency(context.Background(), node, p.V2Ray.LatencyTestURL)
			mu.Lock()
			results[node.ID] = res
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	return results
}

// SelectFastestV2RayNode probes all nodes via real HTTP 204 latency and activates the fastest healthy one.
func (s *Service) SelectFastestV2RayNode() (config.Profile, error) {
	results := s.TestAllV2RayNodesReal()
	var bestID string
	bestLatency := int64(1<<62 - 1)
	for id, res := range results {
		if res.OK && res.LatencyMs >= 0 && res.LatencyMs < bestLatency {
			bestLatency = res.LatencyMs
			bestID = id
		}
	}
	if bestID == "" {
		return s.GetProfile(), fmt.Errorf("未检测到真连接可用的 V2Ray 节点")
	}
	prof, err := s.StartV2Ray(bestID)
	if err != nil {
		return prof, err
	}
	s.hub.Log("info", "v2ray", "已自动优选最快节点 [%s] (真连接 %dms)", s.v2rayMgr.ActiveNodeName(), bestLatency)
	s.emitProfileUpdated(prof)
	return prof, nil
}

func (s *Service) v2rayFailoverLoop(ctx context.Context) {
	consecutiveFails := 0
	for {
		p := s.store.Get()
		interval := time.Duration(p.V2Ray.FailoverIntervalSec) * time.Second
		if interval < 15*time.Second {
			interval = 60 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}

		p = s.store.Get()
		if !p.V2Ray.AutoFailover || !s.v2rayMgr.Running() || len(p.V2Ray.Nodes) < 2 {
			consecutiveFails = 0
			continue
		}
		res := s.v2rayMgr.ProbeActiveHealth(ctx, p.V2Ray.LatencyTestURL)
		if res.OK {
			consecutiveFails = 0
			continue
		}
		consecutiveFails++
		s.hub.Log("warn", "v2ray", "当前节点健康探测失败 (%d/2): %s", consecutiveFails, res.Error)
		if consecutiveFails < 2 {
			continue
		}
		consecutiveFails = 0
		s.hub.Log("warn", "v2ray", "触发自动故障转移，正在寻找最快可用备用节点...")

		activeID := p.V2Ray.ActiveNodeID
		var bestID string
		bestLatency := int64(1<<62 - 1)
		for _, node := range p.V2Ray.Nodes {
			if node.ID == activeID {
				continue
			}
			probe := s.v2rayMgr.TestNodeRealLatency(ctx, node, p.V2Ray.LatencyTestURL)
			if probe.OK && probe.LatencyMs >= 0 && probe.LatencyMs < bestLatency {
				bestLatency = probe.LatencyMs
				bestID = node.ID
			}
		}
		if bestID != "" {
			if nextProf, err := s.StartV2Ray(bestID); err == nil {
				s.hub.Log("info", "v2ray", "自动故障转移成功：已切换至 [%s] (%dms)", s.v2rayMgr.ActiveNodeName(), bestLatency)
				s.emitProfileUpdated(nextProf)
			}
		} else {
			s.hub.Log("error", "v2ray", "自动故障转移未找到其他可用节点")
		}
	}
}

func (s *Service) applyProfile(p config.Profile, autoStartTunnels bool) {
	s.ruleEngine.Reload(p.Rules)
	s.handler.UpdateProfile(p)
	s.v2rayMgr.UpdateConfig(p.V2Ray)
	s.interceptor.UpdateProfile(p)
	s.tunnelMgr.Sync(p.Tunnels, autoStartTunnels)
}

// --- Hot-Update (App Self-Update, GeoIP/GeoSite Hot-Update, profile.yaml Hot-Reload) ---

func (s *Service) updateDialers() []proxy.Dialer {
	if s.v2rayMgr.Running() {
		return []proxy.Dialer{s.v2rayMgr, s.directDialer}
	}
	return []proxy.Dialer{s.directDialer}
}

// CheckForUpdates queries GitHub Releases for a newer version of MyProxifier.
func (s *Service) CheckForUpdates() (updater.UpdateInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	info, err := updater.CheckUpdate(ctx, AppVersion, s.updateDialers()...)
	if err != nil {
		s.hub.Log("warn", "system", "检查软件更新失败: %v", err)
		return updater.UpdateInfo{}, err
	}
	if info.HasUpdate {
		s.hub.Log("info", "system", "发现新版本 %s (当前 %s)", info.LatestVersion, info.CurrentVersion)
		s.hub.Broadcast("update_available", info)
	} else {
		s.hub.Log("info", "system", "当前已是最新版本 (%s)", info.CurrentVersion)
	}
	return info, nil
}

// ApplyAppUpdate downloads, verifies, extracts, and hot-swaps the application to the new release.
func (s *Service) ApplyAppUpdate(info updater.UpdateInfo) error {
	s.mu.Lock()
	if s.updating {
		s.mu.Unlock()
		return fmt.Errorf("已有更新任务正在进行中，请稍候")
	}
	s.updating = true
	quitFn := s.quitHandler
	hidden := s.startedHidden
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.updating = false
		s.mu.Unlock()
	}()

	if info.DownloadURL == "" {
		latest, err := s.CheckForUpdates()
		if err != nil {
			return err
		}
		info = latest
	}
	if !info.HasUpdate && info.DownloadURL == "" {
		return fmt.Errorf("未找到可用的安装包更新")
	}

	var relaunchArgs []string
	if hidden {
		relaunchArgs = []string{"--minimized"}
	}

	s.hub.Log("info", "system", "开始热更新至 %s (%s)...", info.LatestVersion, info.AssetName)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	err := updater.ApplyUpdate(
		ctx,
		info,
		"",
		relaunchArgs,
		func(p updater.UpdateProgress) {
			s.hub.Broadcast("update_progress", p)
			if p.Stage == "verifying" || p.Stage == "extracting" || p.Stage == "applying" || p.Stage == "done" {
				s.hub.Log("info", "system", "[热更新] %s", p.Message)
			}
		},
		func() {
			// Release Wintun, xray.exe, and SSH handles cleanly before replacement
			_ = s.interceptor.Stop()
			_ = s.v2rayMgr.Stop()
			s.tunnelMgr.StopAll()
		},
		func() {
			if quitFn != nil {
				quitFn()
			} else {
				os.Exit(0)
			}
		},
		s.updateDialers()...,
	)
	if err != nil {
		s.hub.Log("error", "system", "应用热更新失败: %v", err)
		return err
	}
	return nil
}

// UpdateGeoData downloads fresh geoip.dat & geosite.dat and hot-reloads Xray without restarting the app
// or disconnecting SSH tunnels.
func (s *Service) UpdateGeoData() (updater.GeoUpdateResult, error) {
	p := s.store.Get()
	targetDir := ""
	if corePath := v2ray.FindCorePath(p.V2Ray.CorePath); corePath != "" {
		targetDir = filepath.Dir(corePath)
	} else if exe, err := os.Executable(); err == nil {
		targetDir = filepath.Dir(exe)
	} else {
		targetDir = "."
	}

	s.hub.Log("info", "v2ray", "正在在线热更新 geoip.dat / geosite.dat 规则库至 %s ...", targetDir)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	res, err := updater.UpdateGeoData(
		ctx,
		targetDir,
		"",
		"",
		func(doSwap func() error) (bool, error) {
			wasRunning := s.v2rayMgr.Running()
			activeNodeID := s.store.Get().V2Ray.ActiveNodeID
			if wasRunning {
				_ = s.v2rayMgr.Stop()
				time.Sleep(250 * time.Millisecond)
			}
			swapErr := doSwap()
			if wasRunning && activeNodeID != "" {
				if startErr := s.v2rayMgr.Start(activeNodeID); startErr != nil {
					s.hub.Log("warn", "v2ray", "规则库替换后重启 Xray 失败: %v", startErr)
				}
			}
			return wasRunning, swapErr
		},
		s.updateDialers()...,
	)
	if err != nil {
		s.hub.Log("error", "v2ray", "规则库热更新失败: %v", err)
		return updater.GeoUpdateResult{}, err
	}
	s.hub.Log("info", "v2ray", "%s", res.Message)
	return res, nil
}

// ReloadProfileFromDisk reloads profile.yaml immediately and hot-applies all rules/tunnels/V2Ray settings.
func (s *Service) ReloadProfileFromDisk() (config.Profile, error) {
	p, err := s.store.ForceReload()
	if err != nil {
		return config.Profile{}, fmt.Errorf("重新加载配置文件失败: %w", err)
	}
	s.applyProfile(p, false)
	s.emitProfileUpdated(p)
	s.hub.Log("info", "system", "已从磁盘热重载配置文件 (%s)", s.store.Path())
	return p, nil
}

func (s *Service) watchProfileLoop(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.store.Get().General.HotReloadConfig {
				continue
			}
			p, changed, err := s.store.ReloadIfChanged()
			if err != nil || !changed {
				continue
			}
			s.applyProfile(p, false)
			s.emitProfileUpdated(p)
			s.hub.Log("info", "system", "检测到 profile.yaml 外部变更，已自动热重载全部规则与配置")
		}
	}
}

func (s *Service) autoCheckUpdateOnce(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(8 * time.Second):
	}
	if !s.store.Get().General.AutoCheckUpdate {
		return
	}
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	info, err := updater.CheckUpdate(checkCtx, AppVersion, s.updateDialers()...)
	if err != nil || !info.HasUpdate {
		return
	}
	s.hub.Log("info", "system", "检测到可用新版本 %s，可在「全局设置」中一键热更新", info.LatestVersion)
	s.hub.Broadcast("update_available", info)
}

func (s *Service) emitProfileUpdated(p config.Profile) {
	s.mu.Lock()
	wailsMode := s.wailsMode
	ctx := s.wailsCtx
	s.mu.Unlock()
	if wailsMode && ctx != nil {
		wailsRuntime.EventsEmit(ctx, "profile:updated", p)
	}
	s.hub.Broadcast("profile_updated", p)
}

func hasWintunDLL() bool {
	exePath, _ := os.Executable()
	exeDir := filepath.Dir(exePath)
	wd, _ := os.Getwd()
	candidates := []string{
		filepath.Join(exeDir, "wintun.dll"),
		filepath.Join(exeDir, "third_party", "wintun", "wintun", "bin", "amd64", "wintun.dll"),
		filepath.Join(wd, "wintun.dll"),
		filepath.Join(wd, "third_party", "wintun", "wintun", "bin", "amd64", "wintun.dll"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}
