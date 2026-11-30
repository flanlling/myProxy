//go:build windows

package app

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"myproxifier/internal/config"
	"myproxifier/internal/syncer"
	"myproxifier/internal/sysproxy"
)

// GetSystemProxyMode returns the live Windows WinINET system proxy mode ("off" | "global" | "pac").
func (s *Service) GetSystemProxyMode() string {
	return sysproxy.CurrentMode()
}

// SetSystemProxyMode switches the Windows WinINET system proxy (off / global / pac) without needing Wintun or admin rights.
func (s *Service) SetSystemProxyMode(mode string) (config.Profile, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = sysproxy.ModeOff
	}
	prof := s.store.Get()
	httpAddr := prof.V2Ray.LocalHTTPAddr
	if httpAddr == "" {
		httpAddr = "127.0.0.1:10809"
	}
	uiAddr := prof.General.UIListenAddr
	if uiAddr == "" {
		uiAddr = "127.0.0.1:17890"
	}
	pacURL := fmt.Sprintf("http://%s/pac.js", uiAddr)

	if err := sysproxy.Apply(mode, httpAddr, pacURL); err != nil {
		return config.Profile{}, err
	}
	p, err := s.store.Update(func(pr *config.Profile) error {
		pr.General.SystemProxyMode = mode
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	labels := map[string]string{
		sysproxy.ModeOff:    "清除系统代理",
		sysproxy.ModeGlobal: "自动配置系统代理 (" + httpAddr + ")",
		sysproxy.ModePAC:    "PAC 自动分流模式 (" + pacURL + ")",
	}
	s.hub.Log("info", "system", "Windows 系统代理已切换为: %s", labels[mode])
	s.emitProfileUpdated(p)
	return p, nil
}

// GetPACScript builds the live PAC script from current rules and V2Ray HTTP proxy address.
func (s *Service) GetPACScript() string {
	p := s.store.Get()
	return sysproxy.GeneratePACScript(p.V2Ray.LocalHTTPAddr, p.Rules)
}

func (s *Service) profilesDir() string {
	return filepath.Join(filepath.Dir(s.store.Path()), "profiles")
}

func sanitizeProfileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("场景名称不能为空")
	}
	for _, bad := range []string{"/", "\\", "..", ":", "*", "?", "\"", "<", ">", "|"} {
		if strings.Contains(name, bad) {
			return "", fmt.Errorf("场景名称不能包含非法字符: %s", bad)
		}
	}
	return name, nil
}

// ListNamedProfiles lists all saved multi-scenario profile names under profiles/.
func (s *Service) ListNamedProfiles() []string {
	entries, err := os.ReadDir(s.profilesDir())
	if err != nil {
		return []string{}
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasSuffix(strings.ToLower(n), ".yaml") {
			names = append(names, strings.TrimSuffix(n, filepath.Ext(n)))
		}
	}
	sort.Strings(names)
	return names
}

// SaveNamedProfile snapshots the current configuration as a reusable named scene profile.
func (s *Service) SaveNamedProfile(name string) ([]string, error) {
	clean, err := sanitizeProfileName(name)
	if err != nil {
		return nil, err
	}
	data, err := s.store.ExportYAML(true)
	if err != nil {
		return nil, err
	}
	dir := s.profilesDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dst := filepath.Join(dir, clean+".yaml")
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		return nil, err
	}
	_, _ = s.store.Update(func(pr *config.Profile) error {
		pr.General.ActiveProfileName = clean
		return nil
	})
	s.hub.Log("info", "system", "已将当前配置保存为场景方案 [%s]", clean)
	return s.ListNamedProfiles(), nil
}

// SwitchNamedProfile loads a saved scene profile and hot-applies all rules, tunnels, and V2Ray nodes.
func (s *Service) SwitchNamedProfile(name string) (config.Profile, error) {
	clean, err := sanitizeProfileName(name)
	if err != nil {
		return config.Profile{}, err
	}
	src := filepath.Join(s.profilesDir(), clean+".yaml")
	data, err := os.ReadFile(src)
	if err != nil {
		return config.Profile{}, fmt.Errorf("未找到场景方案 [%s]: %w", clean, err)
	}
	p, err := s.store.ImportYAML(data)
	if err != nil {
		return config.Profile{}, err
	}
	p, _ = s.store.Update(func(pr *config.Profile) error {
		pr.General.ActiveProfileName = clean
		return nil
	})
	s.applyProfile(p, p.General.AutoStartTunnels)
	s.emitProfileUpdated(p)
	s.hub.Log("info", "system", "已热切换至场景方案 [%s]", clean)
	return p, nil
}

// DeleteNamedProfile removes a saved scene profile file.
func (s *Service) DeleteNamedProfile(name string) ([]string, error) {
	clean, err := sanitizeProfileName(name)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(filepath.Join(s.profilesDir(), clean+".yaml"))
	s.hub.Log("info", "system", "已删除场景方案 [%s]", clean)
	return s.ListNamedProfiles(), nil
}

// SetV2RayAllowLAN toggles 0.0.0.0 LAN proxy sharing on Xray's SOCKS5 & HTTP inbounds.
func (s *Service) SetV2RayAllowLAN(allow bool) (config.Profile, error) {
	p, err := s.store.Update(func(prof *config.Profile) error {
		prof.V2Ray.AllowLAN = allow
		return nil
	})
	if err != nil {
		return config.Profile{}, err
	}
	s.v2rayMgr.UpdateConfig(p.V2Ray)
	if s.v2rayMgr.Running() && p.V2Ray.ActiveNodeID != "" {
		_ = s.v2rayMgr.Start(p.V2Ray.ActiveNodeID)
	}
	if allow {
		s.hub.Log("info", "v2ray", "已开启局域网代理共享 (0.0.0.0)，同 Wi-Fi 设备可使用本机 IP + 端口连接")
	} else {
		s.hub.Log("info", "v2ray", "已关闭局域网代理共享，仅限本机 127.0.0.1 访问")
	}
	return p, nil
}

// GetLANAddresses returns active private IPv4 addresses of this machine for LAN proxy sharing.
func (s *Service) GetLANAddresses() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{}
	}
	var out []string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		lower := strings.ToLower(ifc.Name)
		if strings.Contains(lower, "wintun") || strings.Contains(lower, "myproxifier") || strings.Contains(lower, "singbox") || strings.Contains(lower, "vmware") || strings.Contains(lower, "virtualbox") {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, v4.String())
		}
	}
	return out
}

// PushCloudSync encrypts the full portable profile with AES-256-GCM and pushes it to WebDAV.
func (s *Service) PushCloudSync(cfg config.WebDAVSyncConfig) error {
	if _, err := s.store.Update(func(p *config.Profile) error {
		p.General.WebDAV = cfg
		return nil
	}); err != nil {
		return err
	}
	yamlBytes, err := s.store.ExportYAML(true)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var lastErr error
	for _, d := range s.updateDialers() {
		if err := syncer.PushWebDAV(ctx, cfg, yamlBytes, d); err == nil {
			s.hub.Log("info", "system", "已将 AES-256-GCM 加密配置推送至 WebDAV 云端")
			return nil
		} else {
			lastErr = err
		}
	}
	return lastErr
}

// PullCloudSync downloads the encrypted profile from WebDAV, decrypts it, and hot-applies it.
func (s *Service) PullCloudSync(cfg config.WebDAVSyncConfig) (config.Profile, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var yamlBytes []byte
	var lastErr error
	for _, d := range s.updateDialers() {
		if b, err := syncer.PullWebDAV(ctx, cfg, d); err == nil {
			yamlBytes = b
			lastErr = nil
			break
		} else {
			lastErr = err
		}
	}
	if lastErr != nil {
		return config.Profile{}, lastErr
	}
	p, err := s.store.ImportYAML(yamlBytes)
	if err != nil {
		return config.Profile{}, err
	}
	// Preserve local WebDAV credentials on the pulled profile so future pushes keep working
	p, _ = s.store.Update(func(pr *config.Profile) error {
		pr.General.WebDAV = cfg
		return nil
	})
	s.applyProfile(p, p.General.AutoStartTunnels)
	s.emitProfileUpdated(p)
	s.hub.Log("info", "system", "已从 WebDAV 拉取并热应用云端加密配置")
	return p, nil
}
