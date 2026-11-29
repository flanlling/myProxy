package rules

import (
	"testing"

	"myproxifier/internal/config"
)

func TestEngineMatchingAndPriority(t *testing.T) {
	eng := NewEngine([]config.RuleConfig{
		{
			ID:           "r-block",
			Name:         "Block Ads",
			Enabled:      true,
			Applications: "Any",
			TargetHosts:  "*.ads.example.com",
			TargetPorts:  "80;443",
			Action:       config.ActionBlock,
		},
		{
			ID:           "r-lan",
			Name:         "LAN Direct",
			Enabled:      true,
			Applications: "Any",
			TargetHosts:  "192.168.0.0/16;10.0.0.1-10.0.0.50",
			TargetPorts:  "Any",
			Action:       config.ActionDirect,
		},
		{
			ID:           "r-curl-tunnel",
			Name:         "Curl via SSH",
			Enabled:      true,
			Applications: "curl.exe; *git*",
			TargetHosts:  "Any",
			TargetPorts:  "80;443;8000-9000",
			Action:       config.ActionTunnel,
			TargetID:     "tunnel-1",
		},
		{
			ID:           "r-disabled",
			Name:         "Disabled Rule",
			Enabled:      false,
			Applications: "chrome.exe",
			TargetHosts:  "Any",
			TargetPorts:  "Any",
			Action:       config.ActionBlock,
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
	})

	cases := []struct {
		name       string
		q          Query
		wantAction string
		wantRuleID string
	}{
		{
			name:       "wildcard domain block",
			q:          Query{ProcessName: "chrome.exe", DstHost: "track.ads.example.com", DstPort: 443},
			wantAction: config.ActionBlock,
			wantRuleID: "r-block",
		},
		{
			name:       "bare domain matches *.domain",
			q:          Query{ProcessName: "chrome.exe", DstHost: "ads.example.com", DstPort: 80},
			wantAction: config.ActionBlock,
			wantRuleID: "r-block",
		},
		{
			name:       "CIDR match",
			q:          Query{ProcessName: "curl.exe", DstIP: "192.168.1.50", DstPort: 443},
			wantAction: config.ActionDirect,
			wantRuleID: "r-lan",
		},
		{
			name:       "IP range match",
			q:          Query{ProcessName: "curl.exe", DstIP: "10.0.0.25", DstPort: 8080},
			wantAction: config.ActionDirect,
			wantRuleID: "r-lan",
		},
		{
			name:       "process + port range match tunnel",
			q:          Query{ProcessName: "CURL.EXE", DstIP: "93.184.216.34", DstPort: 8443},
			wantAction: config.ActionTunnel,
			wantRuleID: "r-curl-tunnel",
		},
		{
			name:       "wildcard process match",
			q:          Query{ProcessPath: `C:\Program Files\Git\mingw64\bin\git-remote-https.exe`, DstIP: "140.82.121.4", DstPort: 443},
			wantAction: config.ActionTunnel,
			wantRuleID: "r-curl-tunnel",
		},
		{
			name:       "disabled rule skipped to default",
			q:          Query{ProcessName: "chrome.exe", DstIP: "1.1.1.1", DstPort: 443},
			wantAction: config.ActionDirect,
			wantRuleID: "r-default",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := eng.Match(tc.q)
			if res.Action != tc.wantAction || res.RuleID != tc.wantRuleID {
				t.Fatalf("Match(%+v) = (%s, %s), want (%s, %s)",
					tc.q, res.Action, res.RuleID, tc.wantAction, tc.wantRuleID)
			}
		})
	}
}
