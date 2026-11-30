package config

import "strings"

const (
	ActionDirect = "direct"
	ActionBlock  = "block"
	ActionProxy  = "proxy"
	ActionTunnel = "tunnel"
	ActionV2Ray  = "v2ray"

	ProxyTypeSOCKS5 = "socks5"
	ProxyTypeHTTP   = "http"

	AuthTypeKey      = "key"
	AuthTypePassword = "password"

	HostKeyPolicyTOFU     = "tofu"
	HostKeyPolicyStrict   = "strict"
	HostKeyPolicyInsecure = "insecure"

	RouteModeRules  = "rules"  // Only route IPs/CIDRs from Proxy/Tunnel rules (coexists with singbox_tun & overrides same-subnet LAN)
	RouteModeGlobal = "global" // Intercept all traffic via 0.0.0.0/1 + 128.0.0.0/1 plus /32 rule routes
)

// Profile is the complete user configuration persisted to YAML.
type Profile struct {
	Version string         `yaml:"version" json:"version"`
	General GeneralConfig  `yaml:"general" json:"general"`
	V2Ray   V2RayConfig    `yaml:"v2ray" json:"v2ray"`
	Tunnels []TunnelConfig `yaml:"tunnels" json:"tunnels"`
	Proxies []ProxyConfig  `yaml:"proxies" json:"proxies"`
	Rules   []RuleConfig   `yaml:"rules" json:"rules"`
}

// V2RayConfig configures the integrated V2RayN-compatible Xray core, nodes, and subscriptions.
type V2RayConfig struct {
	AutoStart           bool                `yaml:"auto_start" json:"autoStart"`
	CorePath            string              `yaml:"core_path,omitempty" json:"corePath"`
	LocalSocksAddr      string              `yaml:"local_socks_addr" json:"localSocksAddr"`
	LocalHTTPAddr       string              `yaml:"local_http_addr" json:"localHttpAddr"`
	ActiveNodeID        string              `yaml:"active_node_id,omitempty" json:"activeNodeId"`
	BypassCN            bool                `yaml:"bypass_cn" json:"bypassCn"`
	AllowLAN            bool                `yaml:"allow_lan" json:"allowLan"`
	AutoFailover        bool                `yaml:"auto_failover" json:"autoFailover"`
	FailoverIntervalSec int                 `yaml:"failover_interval_sec" json:"failoverIntervalSec"`
	LatencyTestURL      string              `yaml:"latency_test_url,omitempty" json:"latencyTestUrl"`
	Nodes               []V2RayNode         `yaml:"nodes" json:"nodes"`
	Subscriptions       []V2RaySubscription `yaml:"subscriptions" json:"subscriptions"`
}

// V2RayNode represents a V2RayN-compatible proxy node (VMess / VLESS / Trojan / Shadowsocks / Raw).
type V2RayNode struct {
	ID              string `yaml:"id" json:"id"`
	Name            string `yaml:"name" json:"name"`
	Protocol        string `yaml:"protocol" json:"protocol"` // vmess | vless | trojan | shadowsocks | raw
	Address         string `yaml:"address" json:"address"`
	Port            int    `yaml:"port" json:"port"`
	UUID            string `yaml:"uuid,omitempty" json:"uuid"`                 // UUID or password
	AlterID         int    `yaml:"alter_id,omitempty" json:"alterId"`          // VMess aid
	Security        string `yaml:"security,omitempty" json:"security"`         // VMess cipher / SS method / VLESS encryption
	Flow            string `yaml:"flow,omitempty" json:"flow"`                 // VLESS xtls-rprx-vision
	Network         string `yaml:"network,omitempty" json:"network"`           // tcp | ws | grpc | httpupgrade | xhttp | h2 | kcp
	HeaderType      string `yaml:"header_type,omitempty" json:"headerType"`    // none | http
	Host            string `yaml:"host,omitempty" json:"host"`                 // WS/HTTP host or gRPC authority
	Path            string `yaml:"path,omitempty" json:"path"`                 // WS/HTTP path or gRPC serviceName
	TLS             string `yaml:"tls,omitempty" json:"tls"`                   // "" | tls | reality
	SNI             string `yaml:"sni,omitempty" json:"sni"`
	Fingerprint     string `yaml:"fingerprint,omitempty" json:"fingerprint"`   // chrome | firefox | safari | randomized
	ALPN            string `yaml:"alpn,omitempty" json:"alpn"`
	AllowInsecure   bool   `yaml:"allow_insecure,omitempty" json:"allowInsecure"`
	PublicKey       string `yaml:"public_key,omitempty" json:"publicKey"`      // REALITY pbk
	ShortID         string `yaml:"short_id,omitempty" json:"shortId"`          // REALITY sid
	SpiderX         string `yaml:"spider_x,omitempty" json:"spiderX"`          // REALITY spx
	SubID           string `yaml:"sub_id,omitempty" json:"subId"`
	RawOutboundJSON string `yaml:"raw_outbound_json,omitempty" json:"rawOutboundJson,omitempty"`
}

// V2RaySubscription stores a remote V2RayN subscription feed URL.
type V2RaySubscription struct {
	ID              string `yaml:"id" json:"id"`
	Name            string `yaml:"name" json:"name"`
	URL             string `yaml:"url" json:"url"`
	Enabled         bool   `yaml:"enabled" json:"enabled"`
	AutoUpdateHours int    `yaml:"auto_update_hours,omitempty" json:"autoUpdateHours"`
	FilterExclude   string `yaml:"filter_exclude,omitempty" json:"filterExclude"` // e.g. "过期|剩余流量|官网"
	UpdatedAt       string `yaml:"updated_at,omitempty" json:"updatedAt"`
	NodeCount       int    `yaml:"node_count" json:"nodeCount"`
}

// WebDAVSyncConfig configures E2E AES-256-GCM encrypted cloud profile synchronization over WebDAV.
type WebDAVSyncConfig struct {
	URL        string `yaml:"url,omitempty" json:"url"`
	Username   string `yaml:"username,omitempty" json:"username"`
	Password   string `yaml:"password,omitempty" json:"password"`
	Passphrase string `yaml:"passphrase,omitempty" json:"passphrase"`
	RemoteFile string `yaml:"remote_file,omitempty" json:"remoteFile"`
}

// GeneralConfig controls global interception, DNS, and UI behavior.
type GeneralConfig struct {
	LaunchAtStartup       bool             `yaml:"launch_at_startup" json:"launchAtStartup"`
	HotReloadConfig       bool             `yaml:"hot_reload_config" json:"hotReloadConfig"`
	AutoCheckUpdate       bool             `yaml:"auto_check_update" json:"autoCheckUpdate"`
	GlobalHotkeyEnabled   bool             `yaml:"global_hotkey_enabled" json:"globalHotkeyEnabled"`
	SystemProxyMode       string           `yaml:"system_proxy_mode,omitempty" json:"systemProxyMode"` // "off" | "global" | "pac"
	ActiveProfileName     string           `yaml:"active_profile_name,omitempty" json:"activeProfileName"`
	AutoStartInterception bool             `yaml:"auto_start_interception" json:"autoStartInterception"`
	AutoStartTunnels      bool             `yaml:"auto_start_tunnels" json:"autoStartTunnels"`
	RouteMode             string           `yaml:"route_mode" json:"routeMode"` // "rules" or "global"
	TunName               string           `yaml:"tun_name" json:"tunName"`
	TunAddress            string           `yaml:"tun_address" json:"tunAddress"`
	TunMTU                int              `yaml:"tun_mtu" json:"tunMtu"`
	BypassLAN             bool             `yaml:"bypass_lan" json:"bypassLan"`
	DNSSniff              bool             `yaml:"dns_sniff" json:"dnsSniff"`
	FakeIPEnabled         bool             `yaml:"fake_ip_enabled" json:"fakeIpEnabled"`
	FakeIPCIDR            string           `yaml:"fake_ip_cidr" json:"fakeIpCidr"`
	UpstreamDNS           string           `yaml:"upstream_dns" json:"upstreamDns"`
	DoHEnabled            bool             `yaml:"doh_enabled" json:"dohEnabled"`
	DoHURL                string           `yaml:"doh_url,omitempty" json:"dohUrl"`
	CustomHosts           string           `yaml:"custom_hosts,omitempty" json:"customHosts"`
	DomainDNS             string           `yaml:"domain_dns,omitempty" json:"domainDns"`
	UIListenAddr          string           `yaml:"ui_listen_addr" json:"uiListenAddr"`
	MinimizeToTray        bool             `yaml:"minimize_to_tray" json:"minimizeToTray"`
	LogLevel              string           `yaml:"log_level" json:"logLevel"`
	WebDAV                WebDAVSyncConfig `yaml:"webdav,omitempty" json:"webdav"`
}

// PortForwardConfig configures a static SSH local port forward (-L [bind_addr:]local_port:remote_host:remote_port).
type PortForwardConfig struct {
	BindAddr   string `yaml:"bind_addr,omitempty" json:"bindAddr"`
	LocalPort  int    `yaml:"local_port" json:"localPort"`
	RemoteHost string `yaml:"remote_host" json:"remoteHost"`
	RemotePort int    `yaml:"remote_port" json:"remotePort"`
}

// TunnelConfig configures a built-in native SSH tunnel (dynamic -D and/or static -L port forwards).
type TunnelConfig struct {
	ID                   string              `yaml:"id" json:"id"`
	Name                 string              `yaml:"name" json:"name"`
	Group                string              `yaml:"group,omitempty" json:"group"`
	Enabled              bool                `yaml:"enabled" json:"enabled"`
	AutoConnect          bool                `yaml:"auto_connect" json:"autoConnect"`
	Host                 string              `yaml:"host" json:"host"`
	Port                 int                 `yaml:"port" json:"port"`
	Username             string              `yaml:"username" json:"username"`
	AuthType             string              `yaml:"auth_type" json:"authType"` // "key" or "password"
	PrivateKeyPath       string              `yaml:"private_key_path,omitempty" json:"privateKeyPath"`
	Passphrase           string              `yaml:"passphrase,omitempty" json:"passphrase"`
	Password             string              `yaml:"password,omitempty" json:"password"`
	ExposeLocalSocks     bool                `yaml:"expose_local_socks" json:"exposeLocalSocks"`
	LocalSocksAddr       string              `yaml:"local_socks_addr,omitempty" json:"localSocksAddr"`
	LocalForwards        []PortForwardConfig `yaml:"local_forwards,omitempty" json:"localForwards"`
	RemoteForwards       []PortForwardConfig `yaml:"remote_forwards,omitempty" json:"remoteForwards"`
	UpstreamType         string              `yaml:"upstream_type,omitempty" json:"upstreamType"` // "" | "v2ray" | "proxy" | "tunnel"
	UpstreamID           string              `yaml:"upstream_id,omitempty" json:"upstreamId"`
	KeepaliveInterval    int                 `yaml:"keepalive_interval" json:"keepaliveInterval"` // seconds
	KeepaliveMaxMissed   int                 `yaml:"keepalive_max_missed" json:"keepaliveMaxMissed"`
	AutoReconnect        bool                `yaml:"auto_reconnect" json:"autoReconnect"`
	ReconnectDelaySec    int                 `yaml:"reconnect_delay_sec" json:"reconnectDelaySec"`
	HostKeyPolicy        string              `yaml:"host_key_policy" json:"hostKeyPolicy"` // "tofu", "strict", "insecure"
	KnownHostFingerprint string              `yaml:"known_host_fingerprint,omitempty" json:"knownHostFingerprint"`
}

// ProxyConfig configures an upstream SOCKS5 or HTTP CONNECT proxy server.
type ProxyConfig struct {
	ID       string `yaml:"id" json:"id"`
	Name     string `yaml:"name" json:"name"`
	Type     string `yaml:"type" json:"type"` // "socks5" or "http"
	Host     string `yaml:"host" json:"host"`
	Port     int    `yaml:"port" json:"port"`
	Username string `yaml:"username,omitempty" json:"username"`
	Password string `yaml:"password,omitempty" json:"password"`
}

// RuleConfig configures a Proxifier-style traffic routing rule.
type RuleConfig struct {
	ID           string `yaml:"id" json:"id"`
	Name         string `yaml:"name" json:"name"`
	Enabled      bool   `yaml:"enabled" json:"enabled"`
	Applications string `yaml:"applications" json:"applications"` // e.g. "curl.exe;chrome.exe" or "Any"
	TargetHosts  string `yaml:"target_hosts" json:"targetHosts"`  // e.g. "*.google.com;1.1.1.1" or "Any"
	TargetPorts  string `yaml:"target_ports" json:"targetPorts"`  // e.g. "80;443;8000-9000" or "Any"
	Action       string `yaml:"action" json:"action"`             // "direct", "block", "proxy", "tunnel"
	TargetID     string `yaml:"target_id,omitempty" json:"targetId"`
	IsDefault    bool   `yaml:"is_default,omitempty" json:"isDefault"`
}

// DefaultProfile returns a sensible initial profile with safe defaults.
func DefaultProfile() Profile {
	return Profile{
		Version: "1.0",
		General: GeneralConfig{
			HotReloadConfig:       true,
			AutoCheckUpdate:       true,
			AutoStartInterception: false,
			AutoStartTunnels:      true,
			RouteMode:             RouteModeRules,
			TunName:               "MyProxifier",
			TunAddress:            "198.19.0.1/24",
			TunMTU:                1500,
			BypassLAN:             true,
			DNSSniff:              true,
			FakeIPEnabled:         false,
			FakeIPCIDR:            "198.18.0.0/15",
			UpstreamDNS:           "223.5.5.5:53",
			UIListenAddr:          "127.0.0.1:17890",
			MinimizeToTray:        true,
			LogLevel:              "info",
		},
		V2Ray: V2RayConfig{
			AutoStart:      true,
			LocalSocksAddr: "127.0.0.1:10808",
			LocalHTTPAddr:  "127.0.0.1:10809",
			BypassCN:       true,
			Nodes:          []V2RayNode{},
			Subscriptions:  []V2RaySubscription{},
		},
		Tunnels: []TunnelConfig{},
		Proxies: []ProxyConfig{},
		Rules: []RuleConfig{
			{
				ID:           "rule-local-direct",
				Name:         "Localhost & LAN",
				Enabled:      true,
				Applications: "Any",
				TargetHosts:  "localhost;127.0.0.0/8;10.0.0.0/8;172.16.0.0/12;192.168.0.0/16",
				TargetPorts:  "Any",
				Action:       ActionDirect,
				IsDefault:    false,
			},
			{
				ID:           "rule-default",
				Name:         "Default",
				Enabled:      true,
				Applications: "Any",
				TargetHosts:  "Any",
				TargetPorts:  "Any",
				Action:       ActionDirect,
				IsDefault:    true,
			},
		},
	}
}

// Normalize fills in default values and guarantees a trailing Default rule.
func (p *Profile) Normalize() {
	if p.Version == "" {
		p.Version = "1.0"
	}
	if p.General.RouteMode != RouteModeRules && p.General.RouteMode != RouteModeGlobal {
		p.General.RouteMode = RouteModeRules
	}
	if p.General.TunName == "" {
		p.General.TunName = "MyProxifier"
	}
	if p.General.TunAddress == "" {
		p.General.TunAddress = "198.19.0.1/24"
	}
	if p.General.TunMTU <= 0 {
		p.General.TunMTU = 1500
	}
	if p.General.FakeIPCIDR == "" {
		p.General.FakeIPCIDR = "198.18.0.0/15"
	}
	if p.General.UpstreamDNS == "" {
		p.General.UpstreamDNS = "223.5.5.5:53"
	}
	if strings.TrimSpace(p.General.DoHURL) == "" {
		p.General.DoHURL = "https://dns.alidns.com/dns-query"
	}
	if p.General.UIListenAddr == "" {
		p.General.UIListenAddr = "127.0.0.1:17890"
	}
	if p.General.LogLevel == "" {
		p.General.LogLevel = "info"
	}
	if p.V2Ray.LocalSocksAddr == "" {
		p.V2Ray.LocalSocksAddr = "127.0.0.1:10808"
	}
	if p.V2Ray.LocalHTTPAddr == "" {
		p.V2Ray.LocalHTTPAddr = "127.0.0.1:10809"
	}
	if p.V2Ray.FailoverIntervalSec <= 0 {
		p.V2Ray.FailoverIntervalSec = 60
	}
	if strings.TrimSpace(p.V2Ray.LatencyTestURL) == "" {
		p.V2Ray.LatencyTestURL = "https://www.gstatic.com/generate_204"
	}
	if p.V2Ray.Nodes == nil {
		p.V2Ray.Nodes = []V2RayNode{}
	}
	if p.V2Ray.Subscriptions == nil {
		p.V2Ray.Subscriptions = []V2RaySubscription{}
	}
	if p.Tunnels == nil {
		p.Tunnels = []TunnelConfig{}
	}
	for i := range p.Tunnels {
		if p.Tunnels[i].Port <= 0 {
			p.Tunnels[i].Port = 22
		}
		if p.Tunnels[i].AuthType == "" {
			p.Tunnels[i].AuthType = AuthTypeKey
		}
		if p.Tunnels[i].KeepaliveInterval <= 0 {
			p.Tunnels[i].KeepaliveInterval = 60
		}
		if p.Tunnels[i].KeepaliveMaxMissed <= 0 {
			p.Tunnels[i].KeepaliveMaxMissed = 3
		}
		if p.Tunnels[i].ReconnectDelaySec <= 0 {
			p.Tunnels[i].ReconnectDelaySec = 5
		}
		if p.Tunnels[i].HostKeyPolicy == "" {
			p.Tunnels[i].HostKeyPolicy = HostKeyPolicyTOFU
		}
		if p.Tunnels[i].LocalSocksAddr == "" && p.Tunnels[i].ExposeLocalSocks {
			p.Tunnels[i].LocalSocksAddr = "127.0.0.1:11080"
		}
		if p.Tunnels[i].LocalForwards == nil {
			p.Tunnels[i].LocalForwards = []PortForwardConfig{}
		}
		for j := range p.Tunnels[i].LocalForwards {
			if strings.TrimSpace(p.Tunnels[i].LocalForwards[j].BindAddr) == "" {
				p.Tunnels[i].LocalForwards[j].BindAddr = "127.0.0.1"
			} else {
				p.Tunnels[i].LocalForwards[j].BindAddr = strings.TrimSpace(p.Tunnels[i].LocalForwards[j].BindAddr)
			}
			p.Tunnels[i].LocalForwards[j].RemoteHost = strings.TrimSpace(p.Tunnels[i].LocalForwards[j].RemoteHost)
		}
		if p.Tunnels[i].RemoteForwards == nil {
			p.Tunnels[i].RemoteForwards = []PortForwardConfig{}
		}
		for j := range p.Tunnels[i].RemoteForwards {
			if strings.TrimSpace(p.Tunnels[i].RemoteForwards[j].BindAddr) == "" {
				p.Tunnels[i].RemoteForwards[j].BindAddr = "127.0.0.1"
			} else {
				p.Tunnels[i].RemoteForwards[j].BindAddr = strings.TrimSpace(p.Tunnels[i].RemoteForwards[j].BindAddr)
			}
			if strings.TrimSpace(p.Tunnels[i].RemoteForwards[j].RemoteHost) == "" {
				p.Tunnels[i].RemoteForwards[j].RemoteHost = "127.0.0.1"
			} else {
				p.Tunnels[i].RemoteForwards[j].RemoteHost = strings.TrimSpace(p.Tunnels[i].RemoteForwards[j].RemoteHost)
			}
		}
	}
	if p.Proxies == nil {
		p.Proxies = []ProxyConfig{}
	}
	for i := range p.Proxies {
		p.Proxies[i].Type = strings.ToLower(strings.TrimSpace(p.Proxies[i].Type))
		if p.Proxies[i].Type == "" {
			p.Proxies[i].Type = ProxyTypeSOCKS5
		}
	}

	hasDefault := false
	var nonDefault []RuleConfig
	var defaultRule RuleConfig
	for _, r := range p.Rules {
		if r.Applications == "" {
			r.Applications = "Any"
		}
		if r.TargetHosts == "" {
			r.TargetHosts = "Any"
		}
		if r.TargetPorts == "" {
			r.TargetPorts = "Any"
		}
		if r.Action == "" {
			r.Action = ActionDirect
		}
		if r.IsDefault {
			if !hasDefault {
				r.Enabled = true
				r.Applications = "Any"
				r.TargetHosts = "Any"
				r.TargetPorts = "Any"
				defaultRule = r
				hasDefault = true
			}
			continue
		}
		nonDefault = append(nonDefault, r)
	}
	if !hasDefault {
		defaultRule = RuleConfig{
			ID:           "rule-default",
			Name:         "Default",
			Enabled:      true,
			Applications: "Any",
			TargetHosts:  "Any",
			TargetPorts:  "Any",
			Action:       ActionDirect,
			IsDefault:    true,
		}
	}
	p.Rules = append(nonDefault, defaultRule)
}

// Clone makes a deep copy of Profile, guaranteeing non-nil slices for JSON serialization.
func (p Profile) Clone() Profile {
	cp := p
	cp.V2Ray.Nodes = make([]V2RayNode, len(p.V2Ray.Nodes))
	copy(cp.V2Ray.Nodes, p.V2Ray.Nodes)
	cp.V2Ray.Subscriptions = make([]V2RaySubscription, len(p.V2Ray.Subscriptions))
	copy(cp.V2Ray.Subscriptions, p.V2Ray.Subscriptions)
	cp.Tunnels = make([]TunnelConfig, len(p.Tunnels))
	for i, t := range p.Tunnels {
		t.LocalForwards = make([]PortForwardConfig, len(p.Tunnels[i].LocalForwards))
		copy(t.LocalForwards, p.Tunnels[i].LocalForwards)
		t.RemoteForwards = make([]PortForwardConfig, len(p.Tunnels[i].RemoteForwards))
		copy(t.RemoteForwards, p.Tunnels[i].RemoteForwards)
		cp.Tunnels[i] = t
	}
	cp.Proxies = make([]ProxyConfig, len(p.Proxies))
	copy(cp.Proxies, p.Proxies)
	cp.Rules = make([]RuleConfig, len(p.Rules))
	copy(cp.Rules, p.Rules)
	return cp
}
