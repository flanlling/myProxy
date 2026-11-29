package proxy

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

// Dialer establishes outbound network connections (direct, via proxy, or via SSH tunnel).
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// DirectDialer dials directly over the physical network interface, optionally binding
// sockets via IP_UNICAST_IF to bypass the Wintun virtual adapter and prevent routing loops.
type DirectDialer struct {
	ifaceIndex atomic.Uint32
	timeout    time.Duration
}

// NewDirectDialer creates a DirectDialer.
func NewDirectDialer(timeout time.Duration) *DirectDialer {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &DirectDialer{timeout: timeout}
}

// SetInterfaceIndex configures the Windows physical NIC interface index used for bypass sockets.
// Passing 0 disables explicit interface binding.
func (d *DirectDialer) SetInterfaceIndex(idx uint32) {
	d.ifaceIndex.Store(idx)
}

// InterfaceIndex returns the currently bound physical interface index.
func (d *DirectDialer) InterfaceIndex() uint32 {
	return d.ifaceIndex.Load()
}

// DialContext dials network/addr directly, binding the socket to the physical NIC if set.
func (d *DirectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	nd := &net.Dialer{
		Timeout:   d.timeout,
		KeepAlive: 30 * time.Second,
	}
	idx := d.ifaceIndex.Load()
	if idx != 0 {
		nd.Control = bindInterfaceControl(idx)
	}
	return nd.DialContext(ctx, network, addr)
}

// ListenPacket creates a UDP PacketConn bound to the physical interface (for DNS/UDP bypass).
func (d *DirectDialer) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	lc := &net.ListenConfig{}
	idx := d.ifaceIndex.Load()
	if idx != 0 {
		lc.Control = bindInterfaceControl(idx)
	}
	return lc.ListenPacket(ctx, network, address)
}

// bindInterfaceControl returns a net.Dialer.Control callback that sets IP_UNICAST_IF (Windows).
func bindInterfaceControl(ifIndex uint32) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		// Never bind loopback connections to a physical NIC.
		if host, _, err := net.SplitHostPort(address); err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
				return nil
			}
		}
		var ctrlErr error
		err := c.Control(func(fd uintptr) {
			const (
				ipUnicastIf   = 31 // IP_UNICAST_IF in ws2ipdef.h
				ipv6UnicastIf = 31 // IPV6_UNICAST_IF in ws2ipdef.h
			)
			// For IPv4, Windows expects IP_UNICAST_IF in network byte order (big endian).
			var be [4]byte
			binary.BigEndian.PutUint32(be[:], ifIndex)
			ifVal := int(binary.LittleEndian.Uint32(be[:]))
			if network == "tcp4" || network == "udp4" || network == "tcp" || network == "udp" {
				ctrlErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIf, ifVal)
			}
			if network == "tcp6" || network == "udp6" {
				ctrlErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, ipv6UnicastIf, int(ifIndex))
			}
		})
		if err != nil {
			return err
		}
		return ctrlErr
	}
}
