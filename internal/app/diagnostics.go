//go:build windows

package app

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"myproxifier/internal/config"
	"myproxifier/internal/interceptor"
	"myproxifier/internal/sysproxy"
	"myproxifier/internal/tunnel"
	"myproxifier/internal/v2ray"
)

// DiagnosticItem reports one check result from Network Doctor.
type DiagnosticItem struct {
	Name       string `json:"name"`
	Status     string `json:"status"` // ok | warn | error
	Detail     string `json:"detail"`
	Suggestion string `json:"suggestion,omitempty"`
}

// DiagnosticReport summarizes a full one-click network & proxy health inspection.
type DiagnosticReport struct {
	CheckedAt string           `json:"checkedAt"`
	Summary   string           `json:"summary"`
	Items     []DiagnosticItem `json:"items"`
}

// RunNetworkDiagnostics checks admin privilege, Wintun, physical NIC / TUN conflicts,
// V2Ray real HTTP 204 reachability, SSH tunnels / port conflicts, and upstream DNS.
func (s *Service) RunNetworkDiagnostics() DiagnosticReport {
	prof := s.store.Get()
	items := make([]DiagnosticItem, 0, 8)

	// 1. Admin & Wintun check
	isAdmin := interceptor.IsAdmin()
	wintunOK := hasWintunDLL()
	if isAdmin && wintunOK {
		items = append(items, DiagnosticItem{
			Name:   "管理员权限与 Wintun 驱动",
			Status: "ok",
			Detail: "已获取管理员权限，且检测到 wintun.dll",
		})
	} else {
		st := "warn"
		if !wintunOK {
			st = "error"
		}
		items = append(items, DiagnosticItem{
			Name:       "管理员权限与 Wintun 驱动",
			Status:     st,
			Detail:     fmt.Sprintf("管理员=%v, wintun.dll=%v", isAdmin, wintunOK),
			Suggestion: "如需使用透明拦截，请确保 wintun.dll 与 exe 同目录并以管理员身份运行；若无管理员权限可使用「系统代理 (WinINET/PAC)」模式。",
		})
	}

	// 2. Physical NIC & conflicting third-party TUN adapter check
	var conflictAdapters []string
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 {
				continue
			}
			low := strings.ToLower(ifc.Name)
			if strings.Contains(low, "singbox") || strings.Contains(low, "clash") || strings.Contains(low, "mihomo") || strings.Contains(low, "wireguard") || strings.Contains(low, "tun") {
				if !strings.Contains(low, "myproxifier") {
					conflictAdapters = append(conflictAdapters, ifc.Name)
				}
			}
		}
	}
	if len(conflictAdapters) > 0 {
		items = append(items, DiagnosticItem{
			Name:       "第三方 TUN / VPN 虚拟网卡检测",
			Status:     "warn",
			Detail:     "检测到正在运行的其他虚拟网卡: " + strings.Join(conflictAdapters, ", "),
			Suggestion: "若需与其他 TUN 代理共存，请将路由模式切换为「仅规则模式 (精准 /32 路由)」，或关闭多余的 TUN 客户端避免路由抢占。",
		})
	} else {
		items = append(items, DiagnosticItem{
			Name:   "第三方 TUN / VPN 虚拟网卡检测",
			Status: "ok",
			Detail: "未检测到冲突的第三方 TUN 虚拟网卡",
		})
	}

	// 3. V2Ray / Xray core & real HTTP 204 connectivity
	corePath := v2ray.FindCorePath(prof.V2Ray.CorePath)
	if corePath == "" {
		items = append(items, DiagnosticItem{
			Name:       "V2Ray / Xray 核心连通性",
			Status:     "warn",
			Detail:     "未检测到 xray.exe",
			Suggestion: "将 xray.exe 放至程序同目录或在 V2Ray 核心设置中指定路径。",
		})
	} else if !s.v2rayMgr.Running() {
		items = append(items, DiagnosticItem{
			Name:       "V2Ray / Xray 核心连通性",
			Status:     "warn",
			Detail:     fmt.Sprintf("已就绪 (%s)，当前未启动任何节点", corePath),
			Suggestion: "前往「V2Ray 节点」页面启用一个节点。",
		})
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		probe := s.v2rayMgr.ProbeActiveHealth(ctx, prof.V2Ray.LatencyTestURL)
		cancel()
		if probe.OK {
			items = append(items, DiagnosticItem{
				Name:   "V2Ray / Xray 真连接连通性 (HTTP 204)",
				Status: "ok",
				Detail: fmt.Sprintf("活动节点 [%s] 真连接正常: %s", s.v2rayMgr.ActiveNodeName(), probe.Message),
			})
		} else {
			items = append(items, DiagnosticItem{
				Name:       "V2Ray / Xray 真连接连通性 (HTTP 204)",
				Status:     "error",
				Detail:     fmt.Sprintf("活动节点 [%s] 探测失败: %s", s.v2rayMgr.ActiveNodeName(), probe.Error),
				Suggestion: "请尝试在 V2Ray 页面点击「真连接测速」或「一键优选」切换健康节点，并检查系统时间误差是否在 90 秒内。",
			})
		}
	}

	// 4. SSH Tunnels & Local Port Conflicts
	snap := s.hub.Snapshot()
	if len(prof.Tunnels) == 0 {
		items = append(items, DiagnosticItem{
			Name:   "SSH 隧道与本地端口冲突",
			Status: "ok",
			Detail: "未配置 SSH 隧道",
		})
	} else {
		var conflictMsgs []string
		for _, t := range prof.Tunnels {
			for _, c := range tunnel.CheckPortConflicts(t) {
				conflictMsgs = append(conflictMsgs, fmt.Sprintf("[%s] :%d 被 %s(PID %d)占用", t.Name, c.Port, c.ProcessName, c.PID))
			}
		}
		if len(conflictMsgs) > 0 {
			items = append(items, DiagnosticItem{
				Name:       "SSH 隧道与本地端口冲突",
				Status:     "warn",
				Detail:     fmt.Sprintf("已连接 %d/%d；发现端口冲突: %s", snap.Stats.ConnectedTunnels, len(prof.Tunnels), strings.Join(conflictMsgs, "；")),
				Suggestion: "请关闭占用端口的旧脚本/进程，或修改该隧道的 -D / -L 本地监听端口。",
			})
		} else {
			items = append(items, DiagnosticItem{
				Name:   "SSH 隧道与本地端口冲突",
				Status: "ok",
				Detail: fmt.Sprintf("已连接 %d/%d 条隧道，所有本地监听端口无冲突", snap.Stats.ConnectedTunnels, len(prof.Tunnels)),
			})
		}
	}

	// 5. Upstream DNS latency check
	dnsStart := time.Now()
	dnsCtx, cancelDNS := context.WithTimeout(context.Background(), 4*time.Second)
	_, dnsErr := net.DefaultResolver.LookupIPAddr(dnsCtx, "www.baidu.com")
	cancelDNS()
	if dnsErr == nil {
		items = append(items, DiagnosticItem{
			Name:   "DNS 域名解析状态",
			Status: "ok",
			Detail: fmt.Sprintf("基础解析正常 (%dms)，上游=%s，DoH=%v", time.Since(dnsStart).Milliseconds(), prof.General.UpstreamDNS, prof.General.DoHEnabled),
		})
	} else {
		items = append(items, DiagnosticItem{
			Name:       "DNS 域名解析状态",
			Status:     "error",
			Detail:     "本地 DNS 解析失败: " + dnsErr.Error(),
			Suggestion: "检查物理网络连接，或在「全局设置」中开启 DoH 加密 DNS。",
		})
	}

	// 6. System proxy & interception mode
	spMode := sysproxy.CurrentMode()
	items = append(items, DiagnosticItem{
		Name:   "代理接管模式状态",
		Status: "ok",
		Detail: fmt.Sprintf("Wintun 透明拦截=%v（路由模式=%s），Windows 系统代理=%s", s.interceptor.Running(), prof.General.RouteMode, spMode),
	})

	okCnt, warnCnt, errCnt := 0, 0, 0
	for _, it := range items {
		switch it.Status {
		case "ok":
			okCnt++
		case "warn":
			warnCnt++
		case "error":
			errCnt++
		}
	}
	return DiagnosticReport{
		CheckedAt: time.Now().Format("2006-01-02 15:04:05"),
		Summary:   fmt.Sprintf("诊断完成：正常 %d 项，告警 %d 项，异常 %d 项", okCnt, warnCnt, errCnt),
		Items:     items,
	}
}

func filterAndDedupNodes(nodes []config.V2RayNode, excludeExpr string) []config.V2RayNode {
	var keywords []string
	for _, tok := range strings.FieldsFunc(excludeExpr, func(r rune) bool {
		return r == '|' || r == ';' || r == ',' || r == '\n'
	}) {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok != "" {
			keywords = append(keywords, tok)
		}
	}

	seen := make(map[string]bool, len(nodes))
	out := make([]config.V2RayNode, 0, len(nodes))
	for _, n := range nodes {
		nameLower := strings.ToLower(n.Name)
		skip := false
		for _, kw := range keywords {
			if strings.Contains(nameLower, kw) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		key := fmt.Sprintf("%s|%s|%d|%s|%s", n.Protocol, n.Address, n.Port, n.UUID, n.Path)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, n)
	}
	return out
}

func (s *Service) subAutoRefreshLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p := s.store.Get()
			now := time.Now()
			for _, sub := range p.V2Ray.Subscriptions {
				if !sub.Enabled || sub.AutoUpdateHours <= 0 {
					continue
				}
				due := true
				if sub.UpdatedAt != "" {
					if last, err := time.ParseInLocation("2006-01-02 15:04:05", sub.UpdatedAt, time.Local); err == nil {
						if now.Sub(last) < time.Duration(sub.AutoUpdateHours)*time.Hour {
							due = false
						}
					}
				}
				if due {
					if _, err := s.RefreshV2RaySubscription(sub.ID); err == nil {
						s.emitProfileUpdated(s.store.Get())
					}
				}
			}
		}
	}
}
