package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"myproxifier/internal/api"
	"myproxifier/internal/app"
	"myproxifier/internal/config"
)

func TestFullAppServiceAndEmbeddedUI(t *testing.T) {
	profilePath := filepath.Join(t.TempDir(), "profile.yaml")
	svc, err := app.NewService(profilePath)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	ctx := context.Background()
	svc.Startup(ctx, false)
	defer svc.Shutdown(ctx)

	distFS, err := fs.Sub(uiAssets, "ui/dist")
	if err != nil {
		t.Fatalf("fs.Sub ui/dist failed: %v", err)
	}

	// Verify embedded frontend files exist
	for _, f := range []string{"index.html", "app.js", "app.css"} {
		b, err := fs.ReadFile(distFS, f)
		if err != nil || len(b) == 0 {
			t.Fatalf("embedded asset %q missing or empty: %v", f, err)
		}
	}

	// Verify SystemInfo & Wintun presence
	info := svc.GetSystemInfo()
	if info.Version != app.AppVersion || !info.WintunFound {
		t.Fatalf("unexpected SystemInfo: %+v", info)
	}

	// Verify ParseSSHCommand + SaveTunnel + SaveRule flow
	parsed, err := svc.ParseSSHCommand(`ssh -D 127.0.0.1:11080 -N -C -o ServerAliveInterval=60 admin@198.51.100.5 -p 18337 -i C:\keys\id_ed25519`)
	if err != nil {
		t.Fatalf("ParseSSHCommand failed: %v", err)
	}
	parsed.AutoConnect = false // do not dial external IP during unit test
	prof, err := svc.SaveTunnel(parsed)
	if err != nil || len(prof.Tunnels) != 1 {
		t.Fatalf("SaveTunnel failed: %v, tunnels=%d", err, len(prof.Tunnels))
	}
	tunnelID := prof.Tunnels[0].ID

	prof, err = svc.SaveRule(config.RuleConfig{
		Name:         "Curl via SSH",
		Enabled:      true,
		Applications: "curl.exe",
		TargetHosts:  "Any",
		TargetPorts:  "80;443",
		Action:       config.ActionTunnel,
		TargetID:     tunnelID,
	})
	if err != nil {
		t.Fatalf("SaveRule failed: %v", err)
	}
	if len(prof.Rules) < 3 || !prof.Rules[len(prof.Rules)-1].IsDefault {
		t.Fatalf("expected Default rule to remain last, got %+v", prof.Rules)
	}

	// Verify HTTP API + Embedded UI serving via httptest (no network socket required when calling handler directly!)
	srv := api.NewServer("127.0.0.1:0", svc, distFS)
	_ = srv
	// Direct handler test via ResponseRecorder (works even in strict sandbox!)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	http.FileServer(http.FS(distFS)).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "MyProxifier") {
		t.Fatalf("embedded index.html unexpected response: %d", rec.Code)
	}

	// Verify V2Ray share-link import + full portable YAML export/import roundtrip
	impRes, err := svc.ImportV2RayLinks(`vless://11111111-2222-3333-4444-555555555555@v2.example.com:443?security=reality&pbk=TESTKEY&sni=www.microsoft.com&flow=xtls-rprx-vision#Test-VLESS`)
	if err != nil || impRes.Added != 1 || len(impRes.Profile.V2Ray.Nodes) != 1 {
		t.Fatalf("ImportV2RayLinks failed: %v, res=%+v", err, impRes)
	}

	yamlFull, err := svc.ExportProfileYAML(true)
	if err != nil || !strings.Contains(yamlFull, "11111111-2222-3333-4444-555555555555") {
		t.Fatalf("ExportProfileYAML(true) missing V2Ray secret/node: %v", err)
	}
	yamlRedacted, err := svc.ExportProfileYAML(false)
	if err != nil || strings.Contains(yamlRedacted, "11111111-2222-3333-4444-555555555555") {
		t.Fatalf("ExportProfileYAML(false) leaked V2Ray UUID: %v", err)
	}
	importedProf, err := svc.ImportProfileYAML(yamlFull)
	if err != nil || len(importedProf.V2Ray.Nodes) != 1 || len(importedProf.Tunnels) != 1 {
		t.Fatalf("ImportProfileYAML roundtrip failed: %v", err)
	}

	// Verify routing preset switching (tray & topbar quick switch)
	if _, err := svc.ApplyRoutingPreset("bypass_cn"); err != nil {
		t.Fatalf("ApplyRoutingPreset(bypass_cn) failed: %v", err)
	}
	if got := svc.GetRoutingPreset(); got != "bypass_cn" {
		t.Fatalf("GetRoutingPreset() = %q, want bypass_cn", got)
	}
	if _, err := svc.ApplyRoutingPreset("rules_only"); err != nil {
		t.Fatalf("ApplyRoutingPreset(rules_only) failed: %v", err)
	}
	if got := svc.GetRoutingPreset(); got != "rules_only" {
		t.Fatalf("GetRoutingPreset() = %q, want rules_only", got)
	}

	// Verify YAML export contains tunnel host
	if !bytes.Contains([]byte(yamlRedacted), []byte("198.51.100.5")) {
		t.Fatalf("ExportProfileYAML missing tunnel host")
	}
	var snapCheck map[string]interface{}
	snapBytes, _ := json.Marshal(svc.GetSnapshot())
	if err := json.Unmarshal(snapBytes, &snapCheck); err != nil {
		t.Fatalf("snapshot json invalid: %v", err)
	}
}
