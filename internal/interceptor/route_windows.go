//go:build windows

package interceptor

import (
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"myproxifier/internal/config"
)

// ExtractDesiredRoutes computes the exact IPv4 CIDR routes to install on the Wintun adapter:
//   - In RouteModeGlobal: includes 0.0.0.0/1 + 128.0.0.0/1 PLUS exact /32 & CIDR routes for enabled
//     Proxy/Tunnel rules so same-subnet intranet IPs (e.g. 192.168.1.41/32) override local Wi-Fi /24.
//   - In RouteModeRules: installs ONLY the exact /32 & CIDR routes from enabled Proxy/Tunnel rules
//     (plus FakeIP CIDR when FakeIPEnabled), allowing 100% peaceful coexistence with singbox_tun / Clash TUN.
//
// Protected IPs (loopback, local NIC IPs, local LAN gateways, configured SSH/proxy server IPs) are skipped.
func ExtractDesiredRoutes(profile config.Profile, protectedIPs map[string]bool) []string {
	skip := make(map[string]bool, len(protectedIPs)+len(profile.Tunnels)+len(profile.Proxies))
	for ip := range protectedIPs {
		skip[ip] = true
	}
	// Never route SSH tunnel or upstream proxy server IPs into Wintun!
	for _, t := range profile.Tunnels {
		if ip := net.ParseIP(strings.TrimSpace(t.Host)); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				skip[v4.String()] = true
			}
		}
	}
	for _, p := range profile.Proxies {
		if ip := net.ParseIP(strings.TrimSpace(p.Host)); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				skip[v4.String()] = true
			}
		}
	}
	for _, n := range profile.V2Ray.Nodes {
		if ip := net.ParseIP(strings.TrimSpace(n.Address)); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				skip[v4.String()] = true
			}
		}
	}

	routeSet := make(map[string]struct{})
	if profile.General.RouteMode == config.RouteModeGlobal {
		routeSet["0.0.0.0/1"] = struct{}{}
		routeSet["128.0.0.0/1"] = struct{}{}
	}

	if profile.General.FakeIPEnabled && profile.General.FakeIPCIDR != "" {
		if _, ipNet, err := net.ParseCIDR(profile.General.FakeIPCIDR); err == nil && ipNet.IP.To4() != nil {
			routeSet[ipNet.String()] = struct{}{}
		}
	}

	for _, r := range profile.Rules {
		if !r.Enabled || r.IsDefault {
			continue
		}
		if r.Action != config.ActionProxy && r.Action != config.ActionTunnel && r.Action != config.ActionV2Ray {
			continue
		}
		tokens := strings.FieldsFunc(r.TargetHosts, func(c rune) bool {
			return c == ';' || c == ',' || c == '\n' || c == '\r'
		})
		for _, tok := range tokens {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.EqualFold(tok, "any") || tok == "*" {
				continue
			}
			// CIDR
			if strings.Contains(tok, "/") {
				if _, ipNet, err := net.ParseCIDR(tok); err == nil && ipNet.IP.To4() != nil {
					if ipNet.IP.IsLoopback() {
						continue
					}
					routeSet[ipNet.String()] = struct{}{}
				}
				continue
			}
			// IPv4 range a.b.c.d-e.f.g.h (expand up to 256 host routes)
			if strings.Contains(tok, "-") && !strings.ContainsAny(tok, "*?") {
				parts := strings.SplitN(tok, "-", 2)
				ip1 := net.ParseIP(strings.TrimSpace(parts[0]))
				ip2 := net.ParseIP(strings.TrimSpace(parts[1]))
				if ip1 != nil && ip2 != nil && ip1.To4() != nil && ip2.To4() != nil {
					s := binary.BigEndian.Uint32(ip1.To4())
					e := binary.BigEndian.Uint32(ip2.To4())
					if s <= e && e-s <= 256 {
						for cur := s; cur <= e; cur++ {
							var b [4]byte
							binary.BigEndian.PutUint32(b[:], cur)
							ipStr := net.IP(b[:]).String()
							if !skip[ipStr] && !net.IP(b[:]).IsLoopback() {
								routeSet[ipStr+"/32"] = struct{}{}
							}
						}
					}
				}
				continue
			}
			// Exact IPv4
			if ip := net.ParseIP(tok); ip != nil {
				if v4 := ip.To4(); v4 != nil && !v4.IsLoopback() && !skip[v4.String()] {
					routeSet[v4.String()+"/32"] = struct{}{}
				}
			}
		}
	}

	routes := make([]string, 0, len(routeSet))
	for r := range routeSet {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	return routes
}

func tunGatewayIP(tunCIDR string) (net.IP, net.IP, string, error) {
	ip, ipNet, err := net.ParseCIDR(tunCIDR)
	if err != nil {
		return nil, nil, "", fmt.Errorf("无效的 TUN 地址 %q: %w", tunCIDR, err)
	}
	v4 := ip.To4()
	if v4 == nil {
		return nil, nil, "", fmt.Errorf("TUN 地址必须为 IPv4: %q", tunCIDR)
	}
	mask := net.IP(ipNet.Mask).String()
	gw := make(net.IP, 4)
	copy(gw, v4)
	if gw[3] < 254 {
		gw[3]++
	} else {
		gw[3]--
	}
	return v4, gw, mask, nil
}

// configureTunInterface assigns IPv4 address, MTU, and desired routes to the Wintun adapter.
// When the Wintun adapter closes, Windows automatically removes all routes bound to it.
func configureTunInterface(tunName string, tunCIDR string, mtu int, routes []string) ([]string, error) {
	v4, gw, mask, err := tunGatewayIP(tunCIDR)
	if err != nil {
		return nil, err
	}

	// 1. Set static IPv4 address on Wintun adapter
	if err := runHiddenCmd("netsh", "interface", "ip", "set", "address",
		"name="+tunName, "source=static", "addr="+v4.String(), "mask="+mask, "gateway=none"); err != nil {
		return nil, fmt.Errorf("配置 TUN IP 地址失败: %w", err)
	}

	// 2. Set MTU
	if mtu > 0 {
		_ = runHiddenCmd("netsh", "interface", "ipv4", "set", "subinterface",
			tunName, fmt.Sprintf("mtu=%d", mtu), "store=active")
	}

	// 3. Find interface index of the Wintun adapter
	ifc, err := net.InterfaceByName(tunName)
	if err != nil {
		return nil, fmt.Errorf("查找 TUN 网卡 %q 失败: %w", tunName, err)
	}
	ifIdxStr := strconv.Itoa(ifc.Index)

	// 4. Add desired routes with metric=1
	installed := make([]string, 0, len(routes))
	for _, r := range routes {
		if err := addTunRoute(r, ifIdxStr, gw.String()); err != nil {
			// Best effort: remove any already-added routes if global route failed
			if r == "0.0.0.0/1" || r == "128.0.0.0/1" {
				cleanupTunRoutes(tunName, installed)
				return nil, fmt.Errorf("添加路由 %s 失败: %w", r, err)
			}
			continue
		}
		installed = append(installed, r)
	}
	return installed, nil
}

// syncTunRoutes incrementally adds new routes and deletes removed routes on a live Wintun adapter.
func syncTunRoutes(tunName, tunCIDR string, current, desired []string) []string {
	_, gw, _, err := tunGatewayIP(tunCIDR)
	if err != nil {
		return current
	}
	ifc, err := net.InterfaceByName(tunName)
	if err != nil {
		return current
	}
	ifIdxStr := strconv.Itoa(ifc.Index)

	curSet := make(map[string]bool, len(current))
	for _, r := range current {
		curSet[r] = true
	}
	desSet := make(map[string]bool, len(desired))
	for _, r := range desired {
		desSet[r] = true
	}

	// Delete obsolete routes
	for _, r := range current {
		if !desSet[r] {
			_ = runHiddenCmd("netsh", "interface", "ipv4", "delete", "route", r, ifIdxStr, "store=active")
			delete(curSet, r)
		}
	}
	// Add new routes
	for _, r := range desired {
		if !curSet[r] {
			if err := addTunRoute(r, ifIdxStr, gw.String()); err == nil {
				curSet[r] = true
			}
		}
	}

	out := make([]string, 0, len(curSet))
	for r := range curSet {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func addTunRoute(cidr, ifIdxStr, gw string) error {
	// Try add first; if route already exists, set/replace it.
	if err := runHiddenCmd("netsh", "interface", "ipv4", "add", "route",
		cidr, ifIdxStr, gw, "metric=1", "store=active"); err != nil {
		return runHiddenCmd("netsh", "interface", "ipv4", "set", "route",
			cidr, ifIdxStr, gw, "metric=1", "store=active")
	}
	return nil
}

func cleanupTunRoutes(tunName string, installed []string) {
	ifc, err := net.InterfaceByName(tunName)
	if err != nil {
		return
	}
	ifIdxStr := strconv.Itoa(ifc.Index)
	for _, r := range installed {
		_ = runHiddenCmd("netsh", "interface", "ipv4", "delete", "route", r, ifIdxStr, "store=active")
	}
	// Safety cleanup for legacy split routes
	_ = runHiddenCmd("netsh", "interface", "ipv4", "delete", "route", "0.0.0.0/1", ifIdxStr, "store=active")
	_ = runHiddenCmd("netsh", "interface", "ipv4", "delete", "route", "128.0.0.0/1", ifIdxStr, "store=active")
}

// IsAdmin checks whether the current process has Windows Administrator privileges.
func IsAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	token := windows.Token(0)
	member, err := token.IsMember(sid)
	return err == nil && member
}

func runHiddenCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, string(out))
	}
	return nil
}
