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
	"strings"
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

func TestParseLocalForwardSpec(t *testing.T) {
	cases := []struct {
		spec       string
		wantBind   string
		wantLocal  int
		wantHost   string
		wantRemote int
		wantErr    bool
	}{
		{"5432:172.17.31.15:5432", "127.0.0.1", 5432, "172.17.31.15", 5432, false},
		{"0.0.0.0:8080:localhost:8080", "0.0.0.0", 8080, "localhost", 8080, false},
		{"*:6379:172.17.31.15:6379", "0.0.0.0", 6379, "172.17.31.15", 6379, false},
		{"[::1]:9000:[::1]:9001", "::1", 9000, "::1", 9001, false},
		{"bad-spec", "", 0, "", 0, true},
		{"70000:127.0.0.1:80", "", 0, "", 0, true},
	}
	for _, tc := range cases {
		got, err := ParseLocalForwardSpec(tc.spec)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseLocalForwardSpec(%q) expected error, got %+v", tc.spec, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseLocalForwardSpec(%q) unexpected error: %v", tc.spec, err)
		}
		if got.BindAddr != tc.wantBind || got.LocalPort != tc.wantLocal || got.RemoteHost != tc.wantHost || got.RemotePort != tc.wantRemote {
			t.Fatalf("ParseLocalForwardSpec(%q) = %+v, want %s:%d->%s:%d", tc.spec, got, tc.wantBind, tc.wantLocal, tc.wantHost, tc.wantRemote)
		}
	}
}

func TestParsePowerShellTunnelScript(t *testing.T) {
	ps1 := `
$tunnelArgs = @(
    # Database & middleware forwards
    "-L", "15973:172.17.31.15:15973",
    "-L", "5432:172.17.31.15:5432",
    "-L", "0.0.0.0:8080:localhost:8080",
    "-N",
    "-C",
    "-o", "ServerAliveInterval=60",
    "-o", "ExitOnForwardFailure=yes",
    "root@198.51.100.20",
    "-p", "2222",
    "-i", "$PSScriptRoot\devsql.pem"
)
Start-Process -FilePath "ssh" -ArgumentList $tunnelArgs -NoNewWindow
`
	cfg, err := ParseSSHCommand(ps1, `C:\Users\demo\Downloads`)
	if err != nil {
		t.Fatalf("ParseSSHCommand(ps1) failed: %v", err)
	}
	if cfg.Username != "root" || cfg.Host != "198.51.100.20" || cfg.Port != 2222 {
		t.Fatalf("unexpected endpoint: %+v", cfg)
	}
	if cfg.ExposeLocalSocks {
		t.Fatalf("expected ExposeLocalSocks=false when no -D flag is present")
	}
	if len(cfg.LocalForwards) != 3 {
		t.Fatalf("expected 3 local forwards, got %d: %+v", len(cfg.LocalForwards), cfg.LocalForwards)
	}
	if cfg.LocalForwards[0].LocalPort != 15973 || cfg.LocalForwards[0].RemoteHost != "172.17.31.15" || cfg.LocalForwards[0].BindAddr != "127.0.0.1" {
		t.Fatalf("unexpected first forward: %+v", cfg.LocalForwards[0])
	}
	if cfg.LocalForwards[2].BindAddr != "0.0.0.0" || cfg.LocalForwards[2].LocalPort != 8080 || cfg.LocalForwards[2].RemoteHost != "localhost" {
		t.Fatalf("unexpected third forward: %+v", cfg.LocalForwards[2])
	}
	wantKey := filepath.Join(`C:\Users\demo\Downloads`, "devsql.pem")
	if cfg.PrivateKeyPath != wantKey {
		t.Fatalf("PrivateKeyPath = %q, want %q", cfg.PrivateKeyPath, wantKey)
	}
}

func TestParseBatWrapperFollowingPS1(t *testing.T) {
	dir := t.TempDir()
	ps1Path := filepath.Join(dir, "SSH-Tunnel.ps1")
	batPath := filepath.Join(dir, "Start-Tunnel.bat")

	ps1 := `$tunnelArgs = @(
    "-L", "5432:172.17.31.15:5432",
    "-L", "3306:172.17.31.15:3306",
    "-N", "-C",
    "-o", "ServerAliveInterval=45",
    "root@198.51.100.25",
    "-p", "22",
    "-i", "$PSScriptRoot\devsql.pem"
)`
	bat := `@echo off
start /min powershell -WindowStyle Hidden -ExecutionPolicy Bypass -File "%~dp0SSH-Tunnel.ps1"
`
	if err := os.WriteFile(ps1Path, []byte(ps1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(batPath, []byte(bat), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := ParseSSHFile(batPath)
	if err != nil {
		t.Fatalf("ParseSSHFile(bat) failed: %v", err)
	}
	if cfg.Host != "198.51.100.25" || cfg.Username != "root" || cfg.KeepaliveInterval != 45 {
		t.Fatalf("unexpected config from wrapper: %+v", cfg)
	}
	if len(cfg.LocalForwards) != 2 {
		t.Fatalf("expected 2 local forwards, got %d", len(cfg.LocalForwards))
	}
	wantKey := filepath.Join(dir, "devsql.pem")
	if cfg.PrivateKeyPath != wantKey {
		t.Fatalf("PrivateKeyPath = %q, want %q", cfg.PrivateKeyPath, wantKey)
	}
}

func TestParseOpenSSHConfigAndRemoteForward(t *testing.T) {
	sshCfg := `
Host *
    ServerAliveInterval 45
    User ops

Host dev-bastion
    HostName 198.51.100.40
    Port 2222
    IdentityFile ~/.ssh/dev.pem
    DynamicForward 127.0.0.1:11080
    LocalForward 5432 172.17.31.15:5432
    RemoteForward 0.0.0.0:9090 127.0.0.1:3000
`
	tunnels, err := ParseOpenSSHConfig(sshCfg, `C:\Users\demo`)
	if err != nil {
		t.Fatalf("ParseOpenSSHConfig failed: %v", err)
	}
	if len(tunnels) != 1 {
		t.Fatalf("expected 1 tunnel, got %d", len(tunnels))
	}
	got := tunnels[0]
	if got.Name != "dev-bastion" || got.Host != "198.51.100.40" || got.Port != 2222 || got.Username != "ops" {
		t.Fatalf("unexpected tunnel metadata: %+v", got)
	}
	if len(got.LocalForwards) != 1 || got.LocalForwards[0].LocalPort != 5432 {
		t.Fatalf("unexpected local forwards: %+v", got.LocalForwards)
	}
	if len(got.RemoteForwards) != 1 || got.RemoteForwards[0].BindAddr != "0.0.0.0" || got.RemoteForwards[0].RemotePort != 9090 || got.RemoteForwards[0].LocalPort != 3000 {
		t.Fatalf("unexpected remote forwards: %+v", got.RemoteForwards)
	}

	// Also verify -R CLI flag parsing
	cmdCfg, err := ParseSSHCommand(`ssh -R 8888:127.0.0.1:3000 -N root@198.51.100.41`, "")
	if err != nil {
		t.Fatalf("ParseSSHCommand(-R) failed: %v", err)
	}
	if len(cmdCfg.RemoteForwards) != 1 || cmdCfg.RemoteForwards[0].RemotePort != 8888 || cmdCfg.RemoteForwards[0].LocalPort != 3000 {
		t.Fatalf("unexpected CLI -R forward: %+v", cmdCfg.RemoteForwards)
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

func TestSSHTunnelLocalPortForwardEndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(tmpDir, "devsql.pem")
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

	// Local echo target server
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
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPort, _ := strconv.Atoi(echoPortStr)

	// Mock SSH server
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pubKey.Marshal()) == string(clientSSHPub.Marshal()) {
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

	hub := monitor.NewHub()
	defer hub.Close()
	mgr := NewManager(proxy.NewDirectDialer(5*time.Second), hub, nil)
	defer mgr.StopAll()

	tcfg := config.TunnelConfig{
		ID:               "t-local-fw",
		Name:             "Static -L Tunnel",
		Enabled:          true,
		AutoConnect:      true,
		Host:             sshHost,
		Port:             sshPort,
		Username:         "root",
		AuthType:         config.AuthTypeKey,
		PrivateKeyPath:   keyPath,
		ExposeLocalSocks: false,
		LocalForwards: []config.PortForwardConfig{
			{
				BindAddr:   "127.0.0.1",
				LocalPort:  0, // ephemeral local port
				RemoteHost: echoHost,
				RemotePort: echoPort,
			},
		},
		KeepaliveInterval:  10,
		KeepaliveMaxMissed: 2,
		AutoReconnect:      false,
		HostKeyPolicy:      config.HostKeyPolicyTOFU,
	}
	mgr.Sync([]config.TunnelConfig{tcfg}, true)

	// Wait for connected + active local forward
	deadline := time.Now().Add(5 * time.Second)
	var listenAddr string
	for time.Now().Before(deadline) {
		snap := hub.Snapshot()
		if len(snap.Tunnels) == 1 && snap.Tunnels[0].State == "connected" && len(snap.Tunnels[0].ActiveForwards) == 1 {
			parts := strings.SplitN(snap.Tunnels[0].ActiveForwards[0], " -> ", 2)
			listenAddr = parts[0]
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if listenAddr == "" {
		t.Fatalf("local forward did not come online in time; snapshot=%+v", hub.Snapshot().Tunnels)
	}

	// Connect directly to forwarded local port and verify echo roundtrip
	conn, err := net.DialTimeout("tcp", listenAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial local forward %s failed: %v", listenAddr, err)
	}
	msg := "hello-static-dash-L-forward"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo failed: %v", err)
	}
	_ = conn.Close()
	if string(buf) != msg {
		t.Fatalf("got %q, want %q", string(buf), msg)
	}

	// Stop tunnel and ensure local forward port is closed
	if err := mgr.Stop("t-local-fw"); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if c2, err := net.DialTimeout("tcp", listenAddr, 300*time.Millisecond); err == nil {
		_ = c2.Close()
		t.Fatalf("expected local forward port %s to be closed after tunnel Stop", listenAddr)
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
