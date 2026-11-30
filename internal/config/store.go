package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Store manages thread-safe loading and persistence of Profile with DPAPI secret encryption.
type Store struct {
	mu       sync.RWMutex
	path     string
	profile  Profile
	lastHash [32]byte
}

// NewStore creates a Store backed by path. If the file does not exist, a default profile is created.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:    path,
		profile: DefaultProfile(),
	}
	if err := s.Load(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if saveErr := s.Save(); saveErr != nil {
				return nil, saveErr
			}
			return s, nil
		}
		return nil, err
	}
	return s, nil
}

// Path returns the profile YAML path.
func (s *Store) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// Load reads the profile from disk and decrypts DPAPI secrets.
func (s *Store) Load() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	p, err := parseProfileBytes(data)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)

	s.mu.Lock()
	s.profile = p
	s.lastHash = sum
	s.mu.Unlock()
	return nil
}

// ReloadIfChanged re-reads profile.yaml only when its content hash differs from the last
// hash loaded or saved by Store (prevents redundant reloads after internal saves).
func (s *Store) ReloadIfChanged() (Profile, bool, error) {
	s.mu.RLock()
	path := s.path
	prevHash := s.lastHash
	s.mu.RUnlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, false, err
	}
	sum := sha256.Sum256(data)
	if sum == prevHash {
		return Profile{}, false, nil
	}
	p, err := parseProfileBytes(data)
	if err != nil {
		return Profile{}, false, err
	}

	s.mu.Lock()
	if s.lastHash != prevHash {
		// Another internal write happened concurrently; let the next tick re-check.
		s.mu.Unlock()
		return Profile{}, false, nil
	}
	s.profile = p
	s.lastHash = sum
	cp := s.profile.Clone()
	s.mu.Unlock()
	return cp, true, nil
}

// ForceReload always re-reads profile.yaml from disk and updates in-memory state.
func (s *Store) ForceReload() (Profile, error) {
	if err := s.Load(); err != nil {
		return Profile{}, err
	}
	return s.Get(), nil
}

// Save encrypts secrets and atomically writes the profile to disk.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sum, err := writeProfileToFile(s.path, s.profile.Clone(), true)
	if err != nil {
		return err
	}
	s.lastHash = sum
	return nil
}

// Get returns a deep copy of the current in-memory profile.
func (s *Store) Get() Profile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.profile.Clone()
}

// Replace replaces the current profile, normalizes it, and saves to disk.
func (s *Store) Replace(p Profile) (Profile, error) {
	p.Normalize()
	s.mu.Lock()
	defer s.mu.Unlock()
	sum, err := writeProfileToFile(s.path, p.Clone(), true)
	if err != nil {
		return Profile{}, err
	}
	s.profile = p
	s.lastHash = sum
	return p.Clone(), nil
}

// Update atomically mutates the profile via fn and saves it to disk.
func (s *Store) Update(fn func(p *Profile) error) (Profile, error) {
	s.mu.Lock()
	cp := s.profile.Clone()
	if err := fn(&cp); err != nil {
		s.mu.Unlock()
		return Profile{}, err
	}
	cp.Normalize()
	sum, err := writeProfileToFile(s.path, cp.Clone(), true)
	if err != nil {
		s.mu.Unlock()
		return Profile{}, err
	}
	s.profile = cp
	s.lastHash = sum
	s.mu.Unlock()
	return cp.Clone(), nil
}

// ExportYAML returns YAML bytes (with secrets stripped if includeSecrets is false).
// When includeSecrets is true, secrets are exported in plaintext so the backup file is
// portable across different Windows users/machines.
func (s *Store) ExportYAML(includeSecrets bool) ([]byte, error) {
	cp := s.Get()
	if !includeSecrets {
		for i := range cp.Tunnels {
			cp.Tunnels[i].Password = ""
			cp.Tunnels[i].Passphrase = ""
		}
		for i := range cp.Proxies {
			cp.Proxies[i].Password = ""
		}
		for i := range cp.V2Ray.Nodes {
			cp.V2Ray.Nodes[i].UUID = ""
		}
	}
	return yaml.Marshal(&cp)
}

// ImportYAML parses YAML data, replaces the current profile, and persists it.
func (s *Store) ImportYAML(data []byte) (Profile, error) {
	var p Profile
	if err := yaml.Unmarshal(data, &p); err != nil {
		return Profile{}, fmt.Errorf("invalid profile yaml: %w", err)
	}
	if err := decryptProfileSecrets(&p); err != nil {
		return Profile{}, err
	}
	return s.Replace(p)
}

func parseProfileBytes(data []byte) (Profile, error) {
	var p Profile
	if err := yaml.Unmarshal(data, &p); err != nil {
		return Profile{}, fmt.Errorf("parse profile yaml: %w", err)
	}
	// Preserve sensible true defaults when upgrading from older profile.yaml files missing these keys.
	rawText := string(data)
	if !strings.Contains(rawText, "hot_reload_config:") {
		p.General.HotReloadConfig = true
	}
	if !strings.Contains(rawText, "auto_check_update:") {
		p.General.AutoCheckUpdate = true
	}
	if err := decryptProfileSecrets(&p); err != nil {
		return Profile{}, err
	}
	p.Normalize()
	return p, nil
}

func writeProfileToFile(path string, p Profile, encrypt bool) ([32]byte, error) {
	var zero [32]byte
	if encrypt {
		if err := encryptProfileSecrets(&p); err != nil {
			return zero, err
		}
	}
	data, err := yaml.Marshal(&p)
	if err != nil {
		return zero, fmt.Errorf("marshal profile yaml: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return zero, fmt.Errorf("create config directory: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return zero, fmt.Errorf("write temp profile: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return zero, fmt.Errorf("commit profile: %w", err)
	}
	return sha256.Sum256(data), nil
}

func encryptProfileSecrets(p *Profile) error {
	for i := range p.Tunnels {
		var err error
		if p.Tunnels[i].Password, err = EncryptSecret(p.Tunnels[i].Password); err != nil {
			return err
		}
		if p.Tunnels[i].Passphrase, err = EncryptSecret(p.Tunnels[i].Passphrase); err != nil {
			return err
		}
	}
	for i := range p.Proxies {
		var err error
		if p.Proxies[i].Password, err = EncryptSecret(p.Proxies[i].Password); err != nil {
			return err
		}
	}
	for i := range p.V2Ray.Nodes {
		var err error
		if p.V2Ray.Nodes[i].UUID, err = EncryptSecret(p.V2Ray.Nodes[i].UUID); err != nil {
			return err
		}
	}
	var err error
	if p.General.WebDAV.Password, err = EncryptSecret(p.General.WebDAV.Password); err != nil {
		return err
	}
	if p.General.WebDAV.Passphrase, err = EncryptSecret(p.General.WebDAV.Passphrase); err != nil {
		return err
	}
	return nil
}

func decryptProfileSecrets(p *Profile) error {
	for i := range p.Tunnels {
		var err error
		if p.Tunnels[i].Password, err = DecryptSecret(p.Tunnels[i].Password); err != nil {
			// If a profile was imported from another Windows user, clear undecryptable secret instead of crashing.
			p.Tunnels[i].Password = ""
		}
		if p.Tunnels[i].Passphrase, err = DecryptSecret(p.Tunnels[i].Passphrase); err != nil {
			p.Tunnels[i].Passphrase = ""
		}
	}
	for i := range p.Proxies {
		var err error
		if p.Proxies[i].Password, err = DecryptSecret(p.Proxies[i].Password); err != nil {
			p.Proxies[i].Password = ""
		}
	}
	for i := range p.V2Ray.Nodes {
		var err error
		if p.V2Ray.Nodes[i].UUID, err = DecryptSecret(p.V2Ray.Nodes[i].UUID); err != nil {
			p.V2Ray.Nodes[i].UUID = ""
		}
	}
	if p.General.WebDAV.Password != "" {
		if dec, err := DecryptSecret(p.General.WebDAV.Password); err == nil {
			p.General.WebDAV.Password = dec
		} else {
			p.General.WebDAV.Password = ""
		}
	}
	if p.General.WebDAV.Passphrase != "" {
		if dec, err := DecryptSecret(p.General.WebDAV.Passphrase); err == nil {
			p.General.WebDAV.Passphrase = dec
		} else {
			p.General.WebDAV.Passphrase = ""
		}
	}
	return nil
}
