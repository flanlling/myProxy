package interceptor

import (
	"context"
	"net"
)

// ConnMeta holds process and endpoint metadata for an intercepted connection.
type ConnMeta struct {
	Protocol    string // "TCP" or "UDP"
	PID         uint32
	ProcessName string
	ProcessPath string
	SrcIP       net.IP
	SrcPort     uint16
	DstIP       net.IP
	DstPort     uint16
	DstHost     string // Optional pre-resolved domain from FakeIP / DNS cache
}

// TrafficHandler receives intercepted connections and routes them according to rules.
type TrafficHandler interface {
	HandleTCP(ctx context.Context, conn net.Conn, meta ConnMeta)
	HandleUDP(ctx context.Context, conn net.Conn, meta ConnMeta)
}

// Interceptor is the pluggable OS traffic capture interface (default: Wintun + gVisor Netstack).
type Interceptor interface {
	Start(ctx context.Context) error
	Stop() error
	Running() bool
}
