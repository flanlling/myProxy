package rules

import (
	"bytes"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"myproxifier/internal/config"
)

// Query describes a connection to evaluate against the rule list.
type Query struct {
	ProcessName string // e.g. "curl.exe"
	ProcessPath string // e.g. "C:\Windows\System32\curl.exe"
	DstHost     string // domain name if known (from DNS/SNI/FakeIP)
	DstIP       string // IP address string
	DstPort     uint16
}

// MatchResult is the outcome of evaluating a Query.
type MatchResult struct {
	RuleID   string
	RuleName string
	Action   string // direct | block | proxy | tunnel
	TargetID string
}

type portRange struct {
	min uint16
	max uint16
}

type ipRange struct {
	start net.IP
	end   net.IP
}

type compiledRule struct {
	raw        config.RuleConfig
	anyApp     bool
	appPats    []string
	anyHost    bool
	domainPats []string
	cidrs      []*net.IPNet
	ipRanges   []ipRange
	exactIPs   []net.IP
	anyPort    bool
	ports      []portRange
}

// Engine evaluates traffic against an ordered list of Proxifier rules.
type Engine struct {
	mu    sync.RWMutex
	rules []compiledRule
}

// NewEngine creates an Engine compiled from the given rules.
func NewEngine(list []config.RuleConfig) *Engine {
	e := &Engine{}
	e.Reload(list)
	return e
}

// Reload hot-swaps the active ruleset.
func (e *Engine) Reload(list []config.RuleConfig) {
	compiled := make([]compiledRule, 0, len(list))
	for _, r := range list {
		if !r.Enabled && !r.IsDefault {
			continue
		}
		compiled = append(compiled, compileRule(r))
	}
	e.mu.Lock()
	e.rules = compiled
	e.mu.Unlock()
}

// Match returns the first matching rule's action, or Default/Direct fallback.
func (e *Engine) Match(q Query) MatchResult {
	procName := strings.ToLower(strings.TrimSpace(q.ProcessName))
	procPath := strings.ToLower(strings.TrimSpace(q.ProcessPath))
	if procName == "" && procPath != "" {
		procName = strings.ToLower(filepath.Base(procPath))
	}
	dstHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(q.DstHost), "."))
	dstIPStr := strings.TrimSpace(q.DstIP)
	dstIP := net.ParseIP(dstIPStr)
	if dstIP != nil {
		if v4 := dstIP.To4(); v4 != nil {
			dstIP = v4
		}
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	for i := range e.rules {
		r := &e.rules[i]
		if !r.matchApp(procName, procPath) {
			continue
		}
		if !r.matchPort(q.DstPort) {
			continue
		}
		if !r.matchHost(dstHost, dstIPStr, dstIP) {
			continue
		}
		return MatchResult{
			RuleID:   r.raw.ID,
			RuleName: r.raw.Name,
			Action:   r.raw.Action,
			TargetID: r.raw.TargetID,
		}
	}
	return MatchResult{
		RuleID:   "rule-fallback",
		RuleName: "Default",
		Action:   config.ActionDirect,
	}
}

// HasDomainRules reports whether any active non-default rule checks domain names.
func (e *Engine) HasDomainRules() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for i := range e.rules {
		if !e.rules[i].raw.IsDefault && len(e.rules[i].domainPats) > 0 {
			return true
		}
	}
	return false
}

func compileRule(r config.RuleConfig) compiledRule {
	cr := compiledRule{raw: r}

	// Applications
	appTokens := splitTokens(r.Applications)
	if len(appTokens) == 0 || containsAnyToken(appTokens) {
		cr.anyApp = true
	} else {
		for _, t := range appTokens {
			cr.appPats = append(cr.appPats, strings.ToLower(t))
		}
	}

	// Target Hosts
	hostTokens := splitTokens(r.TargetHosts)
	if len(hostTokens) == 0 || containsAnyToken(hostTokens) {
		cr.anyHost = true
	} else {
		for _, t := range hostTokens {
			lt := strings.ToLower(strings.TrimSuffix(t, "."))
			if strings.Contains(lt, "/") {
				if _, cidr, err := net.ParseCIDR(lt); err == nil {
					cr.cidrs = append(cr.cidrs, cidr)
					continue
				}
			}
			if strings.Contains(lt, "-") && !strings.ContainsAny(lt, "*?") {
				parts := strings.SplitN(lt, "-", 2)
				ip1 := net.ParseIP(strings.TrimSpace(parts[0]))
				ip2 := net.ParseIP(strings.TrimSpace(parts[1]))
				if ip1 != nil && ip2 != nil {
					if v4 := ip1.To4(); v4 != nil {
						ip1 = v4
					}
					if v4 := ip2.To4(); v4 != nil {
						ip2 = v4
					}
					if len(ip1) == len(ip2) {
						cr.ipRanges = append(cr.ipRanges, ipRange{start: ip1, end: ip2})
						continue
					}
				}
			}
			if ip := net.ParseIP(lt); ip != nil {
				if v4 := ip.To4(); v4 != nil {
					ip = v4
				}
				cr.exactIPs = append(cr.exactIPs, ip)
				continue
			}
			cr.domainPats = append(cr.domainPats, lt)
		}
	}

	// Target Ports
	portTokens := splitTokens(r.TargetPorts)
	if len(portTokens) == 0 || containsAnyToken(portTokens) {
		cr.anyPort = true
	} else {
		for _, t := range portTokens {
			if strings.Contains(t, "-") {
				parts := strings.SplitN(t, "-", 2)
				p1, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
				p2, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
				if err1 == nil && err2 == nil && p1 >= 0 && p2 <= 65535 && p1 <= p2 {
					cr.ports = append(cr.ports, portRange{min: uint16(p1), max: uint16(p2)})
				}
			} else if p, err := strconv.Atoi(t); err == nil && p >= 0 && p <= 65535 {
				cr.ports = append(cr.ports, portRange{min: uint16(p), max: uint16(p)})
			}
		}
	}

	return cr
}

func (cr *compiledRule) matchApp(procName, procPath string) bool {
	if cr.anyApp {
		return true
	}
	if procName == "" && procPath == "" {
		return false
	}
	for _, pat := range cr.appPats {
		if strings.ContainsAny(pat, `\/`) {
			if wildcardMatch(pat, procPath) {
				return true
			}
		} else {
			if wildcardMatch(pat, procName) || (procPath != "" && wildcardMatch(pat, filepath.Base(procPath))) {
				return true
			}
		}
	}
	return false
}

func (cr *compiledRule) matchPort(port uint16) bool {
	if cr.anyPort {
		return true
	}
	for _, pr := range cr.ports {
		if port >= pr.min && port <= pr.max {
			return true
		}
	}
	return false
}

func (cr *compiledRule) matchHost(dstHost, dstIPStr string, dstIP net.IP) bool {
	if cr.anyHost {
		return true
	}
	if dstIP != nil {
		for _, ip := range cr.exactIPs {
			if ip.Equal(dstIP) {
				return true
			}
		}
		for _, cidr := range cr.cidrs {
			if cidr.Contains(dstIP) {
				return true
			}
		}
		for _, rng := range cr.ipRanges {
			if len(rng.start) == len(dstIP) && bytes.Compare(dstIP, rng.start) >= 0 && bytes.Compare(dstIP, rng.end) <= 0 {
				return true
			}
		}
	}
	for _, pat := range cr.domainPats {
		if dstHost != "" && matchDomainPattern(pat, dstHost) {
			return true
		}
		if dstIPStr != "" && wildcardMatch(pat, strings.ToLower(dstIPStr)) {
			return true
		}
	}
	return false
}

func matchDomainPattern(pat, host string) bool {
	// "*.example.com" also matches bare "example.com" (Proxifier user expectation).
	if strings.HasPrefix(pat, "*.") {
		base := pat[2:]
		if host == base || strings.HasSuffix(host, "."+base) {
			return true
		}
	}
	return wildcardMatch(pat, host)
}

func splitTokens(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ';' || r == ',' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

func containsAnyToken(tokens []string) bool {
	for _, t := range tokens {
		lt := strings.ToLower(t)
		if lt == "any" || lt == "*" {
			return true
		}
	}
	return false
}

// wildcardMatch supports '*' (any sequence) and '?' (single char).
func wildcardMatch(pattern, str string) bool {
	p, s := 0, 0
	starIdx, matchIdx := -1, 0
	for s < len(str) {
		if p < len(pattern) && (pattern[p] == '?' || pattern[p] == str[s]) {
			p++
			s++
		} else if p < len(pattern) && pattern[p] == '*' {
			starIdx = p
			matchIdx = s
			p++
		} else if starIdx != -1 {
			p = starIdx + 1
			matchIdx++
			s = matchIdx
		} else {
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
