package dns

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestFakeIPAndDNSPacketRoundtrip(t *testing.T) {
	// Build a minimal DNS A query for "api.github.com"
	query := []byte{
		0x12, 0x34, // ID
		0x01, 0x00, // RD=1
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		3, 'a', 'p', 'i',
		6, 'g', 'i', 't', 'h', 'u', 'b',
		3, 'c', 'o', 'm',
		0,
		0x00, 0x01, // QTYPE A
		0x00, 0x01, // QCLASS IN
	}

	info, ok := ParseDNSQuery(query)
	if !ok {
		t.Fatal("ParseDNSQuery returned false")
	}
	if info.Domain != "api.github.com" || info.QType != 1 {
		t.Fatalf("unexpected query info: %+v", info)
	}

	pool := NewFakeIPPool("198.18.0.0/15")
	ip := pool.Allocate(info.Domain)
	if !pool.Contains(ip) {
		t.Fatalf("allocated IP %s outside pool", ip)
	}
	if got, found := pool.Lookup(ip); !found || got != "api.github.com" {
		t.Fatalf("Lookup(%s) = (%q, %v)", ip, got, found)
	}

	resp := BuildFakeDNSResponse(query, info, ip)
	if len(resp) < len(query)+16 {
		t.Fatalf("unexpected short DNS response: %d bytes", len(resp))
	}

	cache := NewCache()
	SniffDNSResponse(resp, cache)
	if got := cache.Lookup(ip.String()); got != "api.github.com" {
		t.Fatalf("SniffDNSResponse cache lookup = %q, want api.github.com", got)
	}
}

func TestSniffTLSAndHTTP(t *testing.T) {
	httpReq := []byte("GET /index.html HTTP/1.1\r\nHost: example.org:8080\r\nUser-Agent: test\r\n\r\n")
	if got := SniffHTTPHost(httpReq); got != "example.org" {
		t.Fatalf("SniffHTTPHost = %q, want example.org", got)
	}

	// Build minimal TLS ClientHello with SNI "secure.example.com"
	sni := "secure.example.com"
	sniExt := make([]byte, 0, 5+len(sni))
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(3+len(sni)))
	sniExt = append(sniExt, 0x00)
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(sni)))
	sniExt = append(sniExt, sni...)

	exts := make([]byte, 0, 4+len(sniExt))
	exts = binary.BigEndian.AppendUint16(exts, 0x0000)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniExt)))
	exts = append(exts, sniExt...)

	body := make([]byte, 0, 64+len(exts))
	body = append(body, 0x03, 0x03)              // TLS 1.2
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 0x00)                    // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // cipher suites
	body = append(body, 0x01, 0x00)              // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)

	if got := SniffTLSClientHelloSNI(rec); got != sni {
		t.Fatalf("SniffTLSClientHelloSNI = %q, want %q", got, sni)
	}
}

func TestFakeIPUniqueness(t *testing.T) {
	pool := NewFakeIPPool("198.18.0.0/15")
	a := pool.Allocate("a.com")
	b := pool.Allocate("b.com")
	if net.IP.Equal(a, b) {
		t.Fatalf("expected distinct FakeIPs, both got %s", a)
	}
	a2 := pool.Allocate("a.com")
	if !a.Equal(a2) {
		t.Fatalf("expected stable FakeIP for same domain: %s vs %s", a, a2)
	}
}

func TestCustomHostsAndDomainDNS(t *testing.T) {
	hosts := `
# Corporate hosts
172.17.31.15 db.corp.internal pg.corp.internal
*.dev.local=192.168.10.20
`
	if ip := LookupCustomHost(hosts, "db.corp.internal"); ip == nil || ip.String() != "172.17.31.15" {
		t.Fatalf("LookupCustomHost exact failed: %v", ip)
	}
	if ip := LookupCustomHost(hosts, "api.dev.local"); ip == nil || ip.String() != "192.168.10.20" {
		t.Fatalf("LookupCustomHost wildcard failed: %v", ip)
	}
	if ip := LookupCustomHost(hosts, "google.com"); ip != nil {
		t.Fatalf("unexpected custom host match: %v", ip)
	}

	rules := `
*.corp.internal=10.0.0.53
git.company.local=192.168.1.2:5353
`
	if srv := MatchDomainDNS(rules, "jira.corp.internal"); srv != "10.0.0.53:53" {
		t.Fatalf("MatchDomainDNS = %q, want 10.0.0.53:53", srv)
	}
	if srv := MatchDomainDNS(rules, "git.company.local"); srv != "192.168.1.2:5353" {
		t.Fatalf("MatchDomainDNS = %q, want 192.168.1.2:5353", srv)
	}
	if srv := MatchDomainDNS(rules, "example.com"); srv != "" {
		t.Fatalf("unexpected DomainDNS match: %q", srv)
	}
}
