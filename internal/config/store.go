package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"gopkg.in/yaml.v3"
)

// Store manages thread-safe loading and persistence of Profile with DPAPI secret encryption.
type Store struct {
	mu      sync.RWMutex
	path    string
	profile Profile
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
	var p Profile
	if err := yaml.Unmarshal(data, &p); err != nil {
		return fmt.Errorf("parse profile yaml: %w", err)
	}
	if err := decryptProfileSecrets(&p); err != nil {
		return err
	}
	p.Normalize()

	s.mu.Lock()
	s.profile = p
	s.mu.Unlock()
	return nil
}

// Save encrypts secrets and atomically writes the profile to disk.
func (s *Store) Save() error {
	s.mu.RLock()
	cp := s.profile.Clone()
	path := s.path
	s.mu.RUnlock()

	return writeProfileToFile(path, cp, true)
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
	if err := writeProfileToFile(s.path, p.Clone(), true); err != nil {
		return Profile{}, err
	}
	s.mu.Lock()
	s.profile = p
	s.mu.Unlock()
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
	if err := writeProfileToFile(s.path, cp.Clone(), true); err != nil {
		s.mu.Unlock()
		return Profile{}, err
	}
	s.profile = cp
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

func writeProfileToFile(path string, p Profile, encrypt bool) error {
	if encrypt {
		if err := encryptProfileSecrets(&p); err != nil {
			return err
		}
	}
	data, err := yaml.Marshal(&p)
	if err != nil {
		return fmt.Errorf("marshal profile yaml: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp profile: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit profile: %w", err)
	}
	return nil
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
	return nil
}
