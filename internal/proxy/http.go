package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"time"
)

// HTTPDialer connects to destinations via an HTTP/HTTPS CONNECT proxy.
type HTTPDialer struct {
	ProxyAddr string
	Username  string
	Password  string
	Base      Dialer
	Timeout   time.Duration
}

// DialContext performs an HTTP CONNECT handshake to addr ("host:port").
func (h *HTTPDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	base := h.Base
	if base == nil {
		base = NewDirectDialer(h.Timeout)
	}
	conn, err := base.DialContext(ctx, "tcp", h.ProxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect http proxy %s: %w", h.ProxyAddr, err)
	}

	deadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n", addr, addr)
	if h.Username != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(h.Username + ":" + h.Password))
		reqStr += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", cred)
	}
	reqStr += "\r\n"

	if _, err := conn.Write([]byte(reqStr)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http connect write: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http connect response read: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("http proxy rejected CONNECT: %s", resp.Status)
	}

	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, br: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}
