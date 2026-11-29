package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"myproxifier/internal/config"
	"myproxifier/internal/monitor"
	"myproxifier/internal/proxy"
)

func TestParseSSHCommand(t *testing.T) {
	cmd := `ssh -D 127.0.0.1:11080 -N -C -o ServerAliveInterval=60 admin@198.51.100.10 -p 18337 -i id_ed25519`
	cfg, err := ParseSSHCommand(cmd, `C:\ssh-keys`)
	if err != nil {
		t.Fatalf("ParseSSHCommand failed: %v", err)
	}
	if cfg.Host != "198.51.100.10" || cfg.Port != 18337 || cfg.Username != "admin" {
		t.Fatalf("unexpected endpoint: %+v", cfg)
	}
	if !cfg.ExposeLocalSocks || cfg.LocalSocksAddr != "127.0.0.1:11080" {
		t.Fatalf("unexpected local socks config: %+v", cfg)
	}
	if cfg.KeepaliveInterval != 60 {
		t.Fatalf("expected keepalive 60, got %d", cfg.KeepaliveInterval)
	}
	wantKey := filepath.Join(`C:\ssh-keys`, "id_ed25519")
	if cfg.PrivateKeyPath != wantKey {
		t.Fatalf("PrivateKeyPath = %q, want %q", cfg.PrivateKeyPath, wantKey)
	}
}

func TestSSHTunnelEndToEndDirectAndLocalSOCKS5(t *testing.T) {
	// 1. Generate client & host Ed25519 keys in temp dir
	tmpDir := t.TempDir()
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(tmpDir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	clientSSHPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Start local echo target server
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

	// 3. Start mock SSH server supporting Ed25519 auth + direct-tcpip forwarding
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == "testuser" && string(pubKey.Marshal()) == string(clientSSHPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, io.EOF
		},
	}
	srvCfg.AddHostKey(hostSigner)

	go func() {
		for {
			tcpConn, err := sshLn.Accept()
			if err != nil {
				return
			}
			go serveMockSSH(tcpConn, srvCfg)
		}
	}()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshLn.Addr().String())
	sshPort, _ := strconv.Atoi(sshPortStr)

	// 4. Start Manager with ExposeLocalSocks on ephemeral port
	hub := monitor.NewHub()
	defer hub.Close()

	var savedFP string
	mgr := NewManager(proxy.NewDirectDialer(5*time.Second), hub, func(id, fp string) {
		savedFP = fp
	})
	defer mgr.StopAll()

	tcfg := config.TunnelConfig{
		ID:                 "t-e2e",
		Name:               "Mock SSH",
		Enabled:            true,
		AutoConnect:        true,
		Host:               sshHost,
		Port:               sshPort,
		Username:           "testuser",
		AuthType:           config.AuthTypeKey,
		PrivateKeyPath:     keyPath,
		ExposeLocalSocks:   true,
		LocalSocksAddr:     "127.0.0.1:0",
		KeepaliveInterval:  10,
		KeepaliveMaxMissed: 2,
		AutoReconnect:      false,
		HostKeyPolicy:      config.HostKeyPolicyTOFU,
	}
	mgr.Sync([]config.TunnelConfig{tcfg}, true)

	// Wait for connected status
	deadline := time.Now().Add(5 * time.Second)
	var localSocksAddr string
	for time.Now().Before(deadline) {
		snap := hub.Snapshot()
		if len(snap.Tunnels) == 1 && snap.Tunnels[0].State == "connected" {
			localSocksAddr = snap.Tunnels[0].LocalSocksAddr
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if localSocksAddr == "" {
		t.Fatalf("tunnel did not connect in time; snapshot=%+v", hub.Snapshot().Tunnels)
	}
	if savedFP == "" {
		t.Fatal("expected TOFU callback to save host fingerprint")
	}

	// 5a. Verify direct-tcpip DialContext through Manager
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := mgr.DialContext(ctx, "t-e2e", "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("direct tunnel dial failed: %v", err)
	}
	msg := "hello-direct-ssh-tunnel"
	_, _ = conn.Write([]byte(msg))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo via direct tunnel failed: %v", err)
	}
	_ = conn.Close()
	if string(buf) != msg {
		t.Fatalf("got %q, want %q", string(buf), msg)
	}

	// 5b. Verify exposed local SOCKS5 port (-D) backed by the SSH tunnel
	s5 := &proxy.SOCKS5Dialer{ProxyAddr: localSocksAddr}
	conn2, err := s5.DialContext(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("socks5 dial via local tunnel port failed: %v", err)
	}
	msg2 := "hello-socks5-over-ssh"
	_, _ = conn2.Write([]byte(msg2))
	buf2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(conn2, buf2); err != nil {
		t.Fatalf("read echo via socks5 tunnel failed: %v", err)
	}
	_ = conn2.Close()
	if string(buf2) != msg2 {
		t.Fatalf("got %q, want %q", string(buf2), msg2)
	}
}

type directTCPIPReq struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

func serveMockSSH(tcpConn net.Conn, cfg *ssh.ServerConfig) {
	defer tcpConn.Close()
	sconn, chans, reqs, err := ssh.NewServerConn(tcpConn, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()

	go func() {
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	}()

	for newChan := range chans {
		if newChan.ChannelType() != "direct-tcpip" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		var payload directTCPIPReq
		if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
			_ = newChan.Reject(ssh.ConnectionFailed, "bad payload")
			continue
		}
		target := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
		remote, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			_ = remote.Close()
			continue
		}
		go ssh.DiscardRequests(chReqs)
		go func() {
			defer ch.Close()
			defer remote.Close()
			go io.Copy(remote, ch)
			_, _ = io.Copy(ch, remote)
		}()
	}
}
