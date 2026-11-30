//go:build windows

package sysproxy

import (
	"strings"
	"testing"

	"myproxifier/internal/config"
)

func TestGeneratePACScript(t *testing.T) {
	pac := GeneratePACScript("127.0.0.1:10809", []config.RuleConfig{
		{
			Name:        "Corp Direct",
			Enabled:     true,
			TargetHosts: "*.corp.internal;git.company.local",
			Action:      config.ActionDirect,
		},
	})
	for _, want := range []string{
		`function FindProxyForURL(url, host)`,
		`"*.corp.internal"`,
		`"git.company.local"`,
		`PROXY 127.0.0.1:10809; DIRECT`,
	} {
		if !strings.Contains(pac, want) {
			t.Fatalf("expected PAC script to contain %q, got:\n%s", want, pac)
		}
	}
}
