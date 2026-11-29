//go:build windows

package interceptor

import (
	"slices"
	"testing"

	"myproxifier/internal/config"
)

func TestExtractDesiredRoutesAndProtection(t *testing.T) {
	prof := config.DefaultProfile()
	prof.General.RouteMode = config.RouteModeRules
	prof.Tunnels = []config.TunnelConfig{
		{ID: "t1", Host: "198.51.100.10", Port: 18337},
	}
	prof.Rules = []config.RuleConfig{
		{
			ID:           "r-company",
			Name:         "company",
			Enabled:      true,
			Applications: "Any",
			TargetHosts:  "192.168.1.41;192.168.1.48;192.168.1.1;192.168.1.11;198.51.100.10;203.0.113.50;10.20.0.0/16;*.corp.example.com",
			TargetPorts:  "Any",
			Action:       config.ActionTunnel,
			TargetID:     "t1",
		},
		{
			ID:           "r-default",
			Name:         "Default",
			Enabled:      true,
			Applications: "Any",
			TargetHosts:  "Any",
			TargetPorts:  "Any",
			Action:       config.ActionDirect,
			IsDefault:    true,
		},
	}

	protected := map[string]bool{
		"192.168.1.1":  true, // LAN gateway
		"192.168.1.11": true, // Local NIC IP
	}

	routes := ExtractDesiredRoutes(prof, protected)
	for _, want := range []string{"192.168.1.41/32", "192.168.1.48/32", "203.0.113.50/32", "10.20.0.0/16"} {
		if !slices.Contains(routes, want) {
			t.Fatalf("expected route %s in %v", want, routes)
		}
	}
	for _, forbidden := range []string{"192.168.1.1/32", "192.168.1.11/32", "198.51.100.10/32", "0.0.0.0/1", "128.0.0.0/1"} {
		if slices.Contains(routes, forbidden) {
			t.Fatalf("unexpected route %s in rules mode: %v", forbidden, routes)
		}
	}

	// Global mode must include split-default routes PLUS /32 rule routes
	prof.General.RouteMode = config.RouteModeGlobal
	globalRoutes := ExtractDesiredRoutes(prof, protected)
	for _, want := range []string{"0.0.0.0/1", "128.0.0.0/1", "192.168.1.41/32", "192.168.1.48/32"} {
		if !slices.Contains(globalRoutes, want) {
			t.Fatalf("expected route %s in global mode: %v", want, globalRoutes)
		}
	}
}

func TestVirtualAdapterFiltering(t *testing.T) {
	if !isVirtualAdapterName("singbox_tun") {
		t.Fatal("singbox_tun should be detected as virtual")
	}
	if !isVirtualAdapterName("MyProxifier") {
		t.Fatal("MyProxifier should be detected as virtual")
	}
	if isVirtualAdapterName("WLAN") {
		t.Fatal("WLAN must not be treated as virtual")
	}
	nic := GetDefaultPhysicalInterface()
	if nic.Index == 0 {
		t.Fatal("expected a non-zero physical NIC index")
	}
	if isVirtualAdapterName(nic.Name) {
		t.Fatalf("GetDefaultPhysicalInterface returned virtual adapter: %+v", nic)
	}
	t.Logf("Detected physical NIC: %s (index %d)", nic.Name, nic.Index)
}
