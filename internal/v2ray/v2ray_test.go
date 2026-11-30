package v2ray

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"myproxifier/internal/config"
)

func TestParseAndExportAllV2RayProtocols(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"HK-VMess","add":"hk.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"hk.example.com"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	vlessURI := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@us.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY123&sid=abcd&spx=%2F&type=tcp#US-Reality"
	trojanURI := "trojan://mySecretPass@jp.example.com:443?security=tls&sni=jp.example.com&type=ws&path=%2Ftr&allowInsecure=1#JP-Trojan"
	ssUser := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:ssPass123"))
	ssURI := "ss://" + ssUser + "@sg.example.com:8388#SG-SS"

	// Test Base64-encoded multi-line subscription blob
	combined := strings.Join([]string{vmessURI, vlessURI, trojanURI, ssURI}, "\n")
	subBlob := base64.StdEncoding.EncodeToString([]byte(combined))

	nodes, err := ParseShareLinks(subBlob)
	if err != nil {
		t.Fatalf("ParseShareLinks failed: %v", err)
	}
	if len(nodes) != 4 {
		t.Fatalf("expected 4 nodes, got %d", len(nodes))
	}

	// Verify VLESS REALITY fields
	vless := nodes[1]
	if vless.Protocol != "vless" || vless.Name != "US-Reality" || vless.TLS != "reality" ||
		vless.PublicKey != "PUBKEY123" || vless.ShortID != "abcd" || vless.Flow != "xtls-rprx-vision" {
		t.Fatalf("unexpected VLESS parsed node: %+v", vless)
	}

	// Verify Trojan fields
	trojan := nodes[2]
	if trojan.Protocol != "trojan" || trojan.UUID != "mySecretPass" || !trojan.AllowInsecure || trojan.Path != "/tr" {
		t.Fatalf("unexpected Trojan parsed node: %+v", trojan)
	}

	// Verify Shadowsocks fields
	ss := nodes[3]
	if ss.Protocol != "shadowsocks" || ss.Security != "aes-256-gcm" || ss.UUID != "ssPass123" || ss.Port != 8388 {
		t.Fatalf("unexpected SS parsed node: %+v", ss)
	}

	// Verify ShareLink Export + Re-Parse roundtrip AND Xray JSON generation for all 4 nodes
	v2Cfg := config.V2RayConfig{
		LocalSocksAddr: "127.0.0.1:10808",
		LocalHTTPAddr:  "127.0.0.1:10809",
		BypassCN:       true,
	}
	for _, n := range nodes {
		exported, err := ExportShareLink(n)
		if err != nil {
			t.Fatalf("ExportShareLink(%s) failed: %v", n.Name, err)
		}
		reparsed, err := ParseShareLinks(exported)
		if err != nil || len(reparsed) != 1 || reparsed[0].Address != n.Address || reparsed[0].Port != n.Port {
			t.Fatalf("roundtrip failed for %s: exported=%q err=%v", n.Name, exported, err)
		}

		xrayBytes, err := GenerateXrayConfig(v2Cfg, n, true)
		if err != nil {
			t.Fatalf("GenerateXrayConfig(%s) failed: %v", n.Name, err)
		}
		var check map[string]interface{}
		if err := json.Unmarshal(xrayBytes, &check); err != nil {
			t.Fatalf("generated Xray JSON invalid for %s: %v", n.Name, err)
		}
		jsonStr := string(xrayBytes)
		if !strings.Contains(jsonStr, `"domainStrategy": "AsIs"`) {
			t.Fatalf("expected domainStrategy AsIs to prevent local DNS poisoning for %s", n.Name)
		}
		idxNonCN := strings.Index(jsonStr, "geosite:geolocation-!cn")
		idxCN := strings.Index(jsonStr, "geosite:cn")
		if idxNonCN < 0 || idxCN < 0 || idxNonCN > idxCN || !strings.Contains(jsonStr, n.Address) {
			t.Fatalf("expected geosite:geolocation-!cn before geosite:cn for %s", n.Name)
		}
	}
}

func TestParseClashYAML(t *testing.T) {
	yml := `
proxies:
  - name: "US-Reality"
    type: vless
    server: 198.51.100.30
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: xtls-rprx-vision
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: test-pubkey
      short-id: ab12
  - name: "JP-SS"
    type: ss
    server: 198.51.100.31
    port: 8388
    cipher: aes-256-gcm
    password: secret
`
	nodes, err := ParseClashYAML([]byte(yml))
	if err != nil {
		t.Fatalf("ParseClashYAML failed: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	if nodes[0].Protocol != "vless" || nodes[0].TLS != "reality" || nodes[0].PublicKey != "test-pubkey" || nodes[0].Flow != "xtls-rprx-vision" {
		t.Fatalf("unexpected vless node: %+v", nodes[0])
	}
	if nodes[1].Protocol != "shadowsocks" || nodes[1].Security != "aes-256-gcm" || nodes[1].UUID != "secret" {
		t.Fatalf("unexpected ss node: %+v", nodes[1])
	}
}
