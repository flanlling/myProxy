package dns

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"
)

type cacheEntry struct {
	domain    string
	expiresAt time.Time
}

// Cache maps IP addresses back to domain names learned from DNS sniffing.
type Cache struct {
	mu      sync.RWMutex
	entries map[string]cacheEntry
}

// NewCache creates a reverse IP -> Domain cache.
func NewCache() *Cache {
	return &Cache{
		entries: make(map[string]cacheEntry),
	}
}

// Put stores an IP -> Domain mapping with a TTL (clamped to [60s, 1h]).
func (c *Cache) Put(ip, domain string, ttl time.Duration) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if ip == "" || domain == "" {
		return
	}
	if ttl < 60*time.Second {
		ttl = 60 * time.Second
	}
	if ttl > time.Hour {
		ttl = time.Hour
	}
	c.mu.Lock()
	if len(c.entries) > 8192 {
		now := time.Now()
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
	}
	c.entries[ip] = cacheEntry{
		domain:    domain,
		expiresAt: time.Now().Add(ttl),
	}
	c.mu.Unlock()
}

// Lookup returns the cached domain for ip, or empty string if unknown/expired.
func (c *Cache) Lookup(ip string) string {
	c.mu.RLock()
	e, ok := c.entries[ip]
	c.mu.RUnlock()
	if !ok || time.Now().After(e.expiresAt) {
		return ""
	}
	return e.domain
}

// FakeIPPool allocates synthetic IPv4 addresses (e.g. 198.18.0.0/15) for remote DNS resolution.
type FakeIPPool struct {
	mu          sync.RWMutex
	network     *net.IPNet
	baseIP      uint32
	maxOffset   uint32
	cursor      uint32
	domainToIP  map[string]net.IP
	ipToDomain  map[uint32]string
}

// NewFakeIPPool initializes a FakeIPPool from cidr (defaults to 198.18.0.0/15).
func NewFakeIPPool(cidr string) *FakeIPPool {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil || ipNet.IP.To4() == nil {
		_, ipNet, _ = net.ParseCIDR("198.18.0.0/15")
	}
	ones, bits := ipNet.Mask.Size()
	hostBits := bits - ones
	if hostBits < 4 {
		hostBits = 16
	}
	maxOffset := uint32((1 << hostBits) - 2)
	if maxOffset > 65000 {
		maxOffset = 65000
	}
	base := binary.BigEndian.Uint32(ipNet.IP.To4())
	// Reserve the first 256 addresses (.0.0 - .0.255) so TUN gateway IP never collides.
	return &FakeIPPool{
		network:    ipNet,
		baseIP:     base,
		maxOffset:  maxOffset,
		cursor:     256,
		domainToIP: make(map[string]net.IP),
		ipToDomain: make(map[uint32]string),
	}
}

// Allocate returns an existing or newly assigned FakeIP for domain.
func (p *FakeIPPool) Allocate(domain string) net.IP {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	p.mu.Lock()
	defer p.mu.Unlock()

	if ip, ok := p.domainToIP[domain]; ok {
		return ip
	}
	p.cursor++
	if p.cursor >= p.maxOffset {
		p.cursor = 257
	}
	raw := p.baseIP + p.cursor
	if oldDomain, existed := p.ipToDomain[raw]; existed {
		delete(p.domainToIP, oldDomain)
	}
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, raw)
	p.domainToIP[domain] = ip
	p.ipToDomain[raw] = domain
	return ip
}

// Lookup returns the original domain for a FakeIP, if present.
func (p *FakeIPPool) Lookup(ip net.IP) (string, bool) {
	v4 := ip.To4()
	if v4 == nil || !p.network.Contains(v4) {
		return "", false
	}
	raw := binary.BigEndian.Uint32(v4)
	p.mu.RLock()
	domain, ok := p.ipToDomain[raw]
	p.mu.RUnlock()
	return domain, ok
}

// Contains reports whether ip belongs to the FakeIP CIDR range.
func (p *FakeIPPool) Contains(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return p.network.Contains(v4)
}
