package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreCloneJSONNonNullSlices(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "profile.yaml"))
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	b, err := json.Marshal(store.Get())
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if strings.Contains(string(b), `"tunnels":null`) || strings.Contains(string(b), `"proxies":null`) || strings.Contains(string(b), `"rules":null`) {
		t.Fatalf("expected empty JSON arrays, got null slices: %s", string(b))
	}
}

func TestStoreDPAPIEncryptionRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.yaml")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	_, err = store.Update(func(p *Profile) error {
		p.Tunnels = append(p.Tunnels, TunnelConfig{
			ID:             "t1",
			Name:           "My SSH",
			Enabled:        true,
			Host:           "example.com",
			Port:           22,
			Username:       "admin",
			AuthType:       AuthTypePassword,
			Password:       "super-secret-password",
			Passphrase:     "key-passphrase",
		})
		return nil
	})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "super-secret-password") {
		t.Fatal("plaintext password leaked to disk YAML!")
	}
	if !strings.Contains(string(raw), "dpapi:") {
		t.Fatal("expected dpapi-encrypted credential in YAML")
	}

	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	got := reloaded.Get()
	if len(got.Tunnels) != 1 || got.Tunnels[0].Password != "super-secret-password" || got.Tunnels[0].Passphrase != "key-passphrase" {
		t.Fatalf("decrypted secrets mismatch: %+v", got.Tunnels)
	}
}

func TestStoreLocalForwardsPersistenceAndClone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	_, err = store.Update(func(p *Profile) error {
		p.Tunnels = append(p.Tunnels, TunnelConfig{
			ID:       "t-fw",
			Name:     "DB Forward",
			Enabled:  true,
			Host:     "198.51.100.20",
			Port:     22,
			Username: "root",
			LocalForwards: []PortForwardConfig{
				{LocalPort: 5432, RemoteHost: "172.17.31.15", RemotePort: 5432},
			},
		})
		p.Tunnels = append(p.Tunnels, TunnelConfig{
			ID:       "t-empty-fw",
			Name:     "No Forward",
			Enabled:  true,
			Host:     "198.51.100.21",
			Port:     22,
			Username: "root",
		})
		return nil
	})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	got := reloaded.Get()
	if len(got.Tunnels) != 2 {
		t.Fatalf("expected 2 tunnels, got %d", len(got.Tunnels))
	}
	if len(got.Tunnels[0].LocalForwards) != 1 || got.Tunnels[0].LocalForwards[0].BindAddr != "127.0.0.1" || got.Tunnels[0].LocalForwards[0].LocalPort != 5432 {
		t.Fatalf("unexpected local forwards: %+v", got.Tunnels[0].LocalForwards)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"localForwards":null`) {
		t.Fatalf("expected non-null localForwards JSON array, got: %s", string(b))
	}
}
