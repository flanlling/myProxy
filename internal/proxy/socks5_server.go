package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// SOCKS5Server is a lightweight RFC 1928 SOCKS5 server (no-auth, CONNECT) used to expose
// local dynamic forwarding ports (like `ssh -D 127.0.0.1:11080`) backed by any Dialer.
type SOCKS5Server struct {
	ListenAddr string
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	OnTraffic  func(sent, recv int64)
	OnError    func(err error)

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

// Start begins accepting local SOCKS5 connections in the background.
func (s *SOCKS5Server) Start() (string, error) {
	ln, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return "", fmt.Errorf("listen local socks5 %s: %w", s.ListenAddr, err)
	}
	s.mu.Lock()
	s.listener = ln
	s.closed = false
	s.mu.Unlock()

	go s.serve(ln)
	return ln.Addr().String(), nil
}

// Addr returns the actual bound address, or empty if not running.
func (s *SOCKS5Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Close stops accepting new SOCKS5 connections.
func (s *SOCKS5Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	s.listener = nil
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *SOCKS5Server) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			if s.OnError != nil {
				s.OnError(err)
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *SOCKS5Server) handleConn(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Version + Methods
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != socks5Version {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	// Accept NO AUTH (0x00)
	if _, err := client.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		return
	}

	// 2. Request
	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil || req[0] != socks5Version {
		return
	}
	if req[1] != socks5CmdConnect {
		_, _ = client.Write([]byte{socks5Version, 0x07, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case socks5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(client, l[:]); err != nil {
			return
		}
		buf := make([]byte, l[0])
		if _, err := io.ReadFull(client, buf); err != nil {
			return
		}
		host = string(buf)
	default:
		_, _ = client.Write([]byte{socks5Version, 0x08, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	upstream, err := s.Dial(ctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = client.Write([]byte{socks5Version, 0x05, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	// Success reply
	if _, err := client.Write([]byte{socks5Version, 0x00, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	// Bidirectional copy
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstream, client)
		if n > 0 && s.OnTraffic != nil {
			s.OnTraffic(n, 0)
		}
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, upstream)
		if n > 0 && s.OnTraffic != nil {
			s.OnTraffic(0, n)
		}
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}
