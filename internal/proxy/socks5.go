package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

const (
	socks5Version = 0x05

	socks5AuthNone     = 0x00
	socks5AuthUserPass = 0x02
	socks5AuthNoAccept = 0xFF

	socks5CmdConnect = 0x01

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04
)

// SOCKS5Dialer connects to destinations through an upstream SOCKS5 proxy (RFC 1928 / RFC 1929).
type SOCKS5Dialer struct {
	ProxyAddr string
	Username  string
	Password  string
	Base      Dialer
	Timeout   time.Duration
}

// DialContext performs a SOCKS5 CONNECT handshake to target addr ("host:port").
func (s *SOCKS5Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	base := s.Base
	if base == nil {
		base = NewDirectDialer(s.Timeout)
	}
	conn, err := base.DialContext(ctx, "tcp", s.ProxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect socks5 proxy %s: %w", s.ProxyAddr, err)
	}

	// Enforce deadline during handshake.
	deadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	if err := s.handshake(conn, addr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (s *SOCKS5Dialer) handshake(conn net.Conn, targetAddr string) error {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 0 || portNum > 65535 {
		return fmt.Errorf("invalid target port %q", portStr)
	}

	// 1. Greeting
	methods := []byte{socks5AuthNone}
	if s.Username != "" {
		methods = append(methods, socks5AuthUserPass)
	}
	req := make([]byte, 0, 2+len(methods))
	req = append(req, socks5Version, byte(len(methods)))
	req = append(req, methods...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if resp[0] != socks5Version {
		return fmt.Errorf("unexpected socks version: %d", resp[0])
	}

	// 2. Authentication
	switch resp[1] {
	case socks5AuthNone:
	case socks5AuthUserPass:
		if s.Username == "" {
			return errors.New("socks5 proxy requires username/password authentication")
		}
		if len(s.Username) > 255 || len(s.Password) > 255 {
			return errors.New("socks5 credentials exceed 255 bytes")
		}
		authBuf := make([]byte, 0, 3+len(s.Username)+len(s.Password))
		authBuf = append(authBuf, 0x01, byte(len(s.Username)))
		authBuf = append(authBuf, s.Username...)
		authBuf = append(authBuf, byte(len(s.Password)))
		authBuf = append(authBuf, s.Password...)
		if _, err := conn.Write(authBuf); err != nil {
			return fmt.Errorf("socks5 auth write: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("socks5 auth read: %w", err)
		}
		if authResp[1] != 0x00 {
			return errors.New("socks5 authentication failed")
		}
	case socks5AuthNoAccept:
		return errors.New("socks5 proxy rejected all authentication methods")
	default:
		return fmt.Errorf("unsupported socks5 auth method: %d", resp[1])
	}

	// 3. CONNECT request
	connectReq := make([]byte, 0, 7+len(host))
	connectReq = append(connectReq, socks5Version, socks5CmdConnect, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			connectReq = append(connectReq, socks5AtypIPv4)
			connectReq = append(connectReq, v4...)
		} else {
			connectReq = append(connectReq, socks5AtypIPv6)
			connectReq = append(connectReq, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("target domain name exceeds 255 bytes")
		}
		connectReq = append(connectReq, socks5AtypDomain, byte(len(host)))
		connectReq = append(connectReq, host...)
	}
	connectReq = binary.BigEndian.AppendUint16(connectReq, uint16(portNum))

	if _, err := conn.Write(connectReq); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}

	// 4. CONNECT reply
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 connect reply read: %w", err)
	}
	if hdr[0] != socks5Version {
		return fmt.Errorf("invalid socks5 reply version: %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed: %s (code 0x%02x)", socks5ReplyText(hdr[1]), hdr[1])
	}

	// Consume BND.ADDR + BND.PORT
	var discardLen int
	switch hdr[3] {
	case socks5AtypIPv4:
		discardLen = 4 + 2
	case socks5AtypIPv6:
		discardLen = 16 + 2
	case socks5AtypDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return fmt.Errorf("socks5 reply domain len read: %w", err)
		}
		discardLen = int(dlen[0]) + 2
	default:
		return fmt.Errorf("unknown socks5 address type in reply: %d", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(discardLen)); err != nil {
		return fmt.Errorf("socks5 reply tail read: %w", err)
	}
	return nil
}

func socks5ReplyText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}
