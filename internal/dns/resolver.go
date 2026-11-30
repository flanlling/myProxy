package dns

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"myproxifier/internal/proxy"
)

// LookupCustomHost matches domain against user-defined hosts lines.
// Supports both standard hosts format ("172.17.31.15 db.corp.internal")
// and key=value format ("*.corp.internal=172.17.31.15").
func LookupCustomHost(customHostsText, domain string) net.IP {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" || strings.TrimSpace(customHostsText) == "" {
		return nil
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(customHostsText, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.Contains(line, "=") {
			parts := strings.SplitN(line, "=", 2)
			pat := strings.ToLower(strings.TrimSpace(parts[0]))
			ip := net.ParseIP(strings.TrimSpace(parts[1])).To4()
			if ip != nil && matchDomainPattern(pat, domain) {
				return ip
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0]).To4()
		if ip == nil {
			continue
		}
		for _, hostPat := range fields[1:] {
			if matchDomainPattern(strings.ToLower(hostPat), domain) {
				return ip
			}
		}
	}
	return nil
}

// MatchDomainDNS checks private-domain DNS routing rules such as:
//   *.corp.internal=10.0.0.53:53
//   corp.local=192.168.1.2
func MatchDomainDNS(domainDNSText, domain string) string {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" || strings.TrimSpace(domainDNSText) == "" {
		return ""
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(domainDNSText, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			parts = strings.Fields(line)
			if len(parts) != 2 {
				continue
			}
		}
		pat := strings.ToLower(strings.TrimSpace(parts[0]))
		srv := strings.TrimSpace(parts[1])
		if srv == "" {
			continue
		}
		if matchDomainPattern(pat, domain) {
			if !strings.Contains(srv, ":") {
				srv += ":53"
			}
			return srv
		}
	}
	return ""
}

// QueryDoH sends a raw DNS wire query over RFC 8484 DNS-over-HTTPS (POST application/dns-message).
func QueryDoH(ctx context.Context, dohURL string, queryWire []byte, dialer proxy.Dialer) ([]byte, error) {
	tr := &http.Transport{
		TLSHandshakeTimeout: 4 * time.Second,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
	}
	if dialer != nil {
		tr.DialContext = dialer.DialContext
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(dohURL), bytes.NewReader(queryWire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil || len(body) < 12 {
		return nil, fmt.Errorf("invalid DoH wire response")
	}
	return body, nil
}

func matchDomainPattern(pattern, domain string) bool {
	pattern = strings.TrimSuffix(strings.TrimSpace(pattern), ".")
	if pattern == "" {
		return false
	}
	if pattern == domain {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".corp.internal"
		if strings.HasSuffix(domain, suffix) || domain == pattern[2:] {
			return true
		}
	}
	ok, _ := path.Match(pattern, domain)
	return ok
}
