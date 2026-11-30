//go:build windows

package sysproxy

import (
	"fmt"
	"strings"
	"syscall"

	"golang.org/x/sys/windows/registry"

	"myproxifier/internal/config"
)

const (
	ModeOff    = "off"
	ModeGlobal = "global"
	ModePAC    = "pac"

	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	defaultProxyBypass  = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)

var (
	modWininet            = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOption = modWininet.NewProc("InternetSetOptionW")
)

// Apply configures the Windows WinINET system proxy (off / global / pac) without requiring admin privileges.
func Apply(mode, httpProxyAddr, pacURL string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("打开 Windows 代理注册表项失败: %w", err)
	}
	defer k.Close()

	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ModeOff:
		if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
			return err
		}
		_ = k.DeleteValue("AutoConfigURL")
	case ModeGlobal:
		if strings.TrimSpace(httpProxyAddr) == "" {
			httpProxyAddr = "127.0.0.1:10809"
		}
		if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
			return err
		}
		if err := k.SetStringValue("ProxyServer", httpProxyAddr); err != nil {
			return err
		}
		if err := k.SetStringValue("ProxyOverride", defaultProxyBypass); err != nil {
			return err
		}
		_ = k.DeleteValue("AutoConfigURL")
	case ModePAC:
		if strings.TrimSpace(pacURL) == "" {
			return fmt.Errorf("PAC URL 不能为空")
		}
		if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
			return err
		}
		if err := k.SetStringValue("AutoConfigURL", pacURL); err != nil {
			return err
		}
	default:
		return fmt.Errorf("不支持的系统代理模式: %q", mode)
	}

	notifyWinINETRefresh()
	return nil
}

// CurrentMode inspects the Windows registry and returns "off", "global", or "pac".
func CurrentMode() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return ModeOff
	}
	defer k.Close()

	if autoURL, _, err := k.GetStringValue("AutoConfigURL"); err == nil && strings.TrimSpace(autoURL) != "" {
		return ModePAC
	}
	if en, _, err := k.GetIntegerValue("ProxyEnable"); err == nil && en == 1 {
		return ModeGlobal
	}
	return ModeOff
}

// GeneratePACScript generates a lightweight PAC file routing LAN/direct hosts directly
// and forwarding all other traffic via PROXY httpProxyAddr.
func GeneratePACScript(httpProxyAddr string, rules []config.RuleConfig) string {
	if strings.TrimSpace(httpProxyAddr) == "" {
		httpProxyAddr = "127.0.0.1:10809"
	}
	var directPatterns []string
	for _, r := range rules {
		if !r.Enabled || r.IsDefault || r.Action != config.ActionDirect {
			continue
		}
		for _, tok := range strings.Split(r.TargetHosts, ";") {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.EqualFold(tok, "Any") || strings.Contains(tok, "/") {
				continue
			}
			directPatterns = append(directPatterns, fmt.Sprintf("%q", tok))
		}
	}

	return fmt.Sprintf(`function FindProxyForURL(url, host) {
  if (isPlainHostName(host) ||
      shExpMatch(host, "*.local") ||
      host === "localhost" ||
      isInNet(host, "127.0.0.0", "255.0.0.0") ||
      isInNet(host, "10.0.0.0", "255.0.0.0") ||
      isInNet(host, "172.16.0.0", "255.240.0.0") ||
      isInNet(host, "192.168.0.0", "255.255.0.0")) {
    return "DIRECT";
  }
  var directRules = [%s];
  for (var i = 0; i < directRules.length; i++) {
    if (shExpMatch(host, directRules[i])) {
      return "DIRECT";
    }
  }
  return "PROXY %s; DIRECT";
}
`, strings.Join(directPatterns, ", "), httpProxyAddr)
}

func notifyWinINETRefresh() {
	const (
		internetOptionSettingsChanged = 39
		internetOptionRefresh         = 37
	)
	_, _, _ = procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}
