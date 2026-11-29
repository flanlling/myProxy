package proxy

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"myproxifier/internal/config"
)

// CheckResult reports the outcome of testing a proxy server or SSH tunnel.
type CheckResult struct {
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latencyMs"`
	Target    string `json:"target"`
	Message   string `json:"message"`
	Error     string `json:"error,omitempty"`
}

// NewDialerFromConfig creates a SOCKS5 or HTTP CONNECT dialer from ProxyConfig.
func NewDialerFromConfig(cfg config.ProxyConfig, base Dialer) (Dialer, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	switch cfg.Type {
	case config.ProxyTypeSOCKS5:
		return &SOCKS5Dialer{
			ProxyAddr: addr,
			Username:  cfg.Username,
			Password:  cfg.Password,
			Base:      base,
			Timeout:   15 * time.Second,
		}, nil
	case config.ProxyTypeHTTP:
		return &HTTPDialer{
			ProxyAddr: addr,
			Username:  cfg.Username,
			Password:  cfg.Password,
			Base:      base,
			Timeout:   15 * time.Second,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported proxy type: %q", cfg.Type)
	}
}

// CheckProxy verifies that the configured proxy can establish a tunnel to targetHostPort.
func CheckProxy(ctx context.Context, cfg config.ProxyConfig, base Dialer, targetHostPort string) CheckResult {
	if targetHostPort == "" {
		targetHostPort = "www.google.com:80"
	}
	dialer, err := NewDialerFromConfig(cfg, base)
	if err != nil {
		return CheckResult{OK: false, Target: targetHostPort, Error: err.Error()}
	}

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	start := time.Now()
	conn, err := dialer.DialContext(cctx, "tcp", targetHostPort)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return CheckResult{
			OK:        false,
			LatencyMs: latency,
			Target:    targetHostPort,
			Error:     err.Error(),
		}
	}
	_ = conn.Close()
	return CheckResult{
		OK:        true,
		LatencyMs: latency,
		Target:    targetHostPort,
		Message:   fmt.Sprintf("Connected to %s via %s (%dms)", targetHostPort, cfg.Name, latency),
	}
}
