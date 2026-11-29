package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSOCKS5ServerAndClientEndToEnd(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srv := &SOCKS5Server{
		ListenAddr: "127.0.0.1:0",
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return net.DialTimeout(network, addr, 5*time.Second)
		},
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client := &SOCKS5Dialer{ProxyAddr: addr}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := client.DialContext(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("SOCKS5Dialer failed: %v", err)
	}
	defer conn.Close()

	payload := "socks5-roundtrip-ok"
	_, _ = conn.Write([]byte(payload))
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != payload {
		t.Fatalf("got %q, want %q", string(buf), payload)
	}
}

func TestHTTPConnectDialerWithBasicAuth(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Mock HTTP CONNECT proxy requiring Basic Auth alice:secret
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect || req.Header.Get("Proxy-Authorization") != wantAuth {
					_, _ = client.Write([]byte("HTTP/1.1 407 Proxy Auth Required\r\n\r\n"))
					return
				}
				remote, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
				if err != nil {
					_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer remote.Close()
				_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				go io.Copy(remote, br)
				_, _ = io.Copy(client, remote)
			}(c)
		}
	}()

	dialer := &HTTPDialer{
		ProxyAddr: proxyLn.Addr().String(),
		Username:  "alice",
		Password:  "secret",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := dialer.DialContext(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("HTTPDialer failed: %v", err)
	}
	defer conn.Close()

	msg := "http-connect-tunnel-ok"
	_, _ = conn.Write([]byte(msg))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("got %q, want %q", string(buf), msg)
	}

	// Verify wrong password fails cleanly
	bad := &HTTPDialer{ProxyAddr: proxyLn.Addr().String(), Username: "alice", Password: "wrong"}
	if _, err := bad.DialContext(ctx, "tcp", echoLn.Addr().String()); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("expected 407 error for bad auth, got: %v", err)
	}
}
