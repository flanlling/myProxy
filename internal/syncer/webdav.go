package syncer

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"myproxifier/internal/config"
	"myproxifier/internal/proxy"
)

var envelopeMagic = []byte("MPXENC01") // 8-byte header

// EncryptEnvelope encrypts plaintext with AES-256-GCM using a key derived from passphrase + random 16-byte salt.
// Wire format: [8B magic][16B salt][12B nonce][ciphertext + 16B GCM tag]
func EncryptEnvelope(plaintext []byte, passphrase string) ([]byte, error) {
	if strings.TrimSpace(passphrase) == "" {
		return nil, errors.New("加密云同步主密码不能为空")
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key := deriveKey(passphrase, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, envelopeMagic)

	out := make([]byte, 0, len(envelopeMagic)+len(salt)+len(nonce)+len(sealed))
	out = append(out, envelopeMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// DecryptEnvelope decrypts an AES-256-GCM envelope produced by EncryptEnvelope.
func DecryptEnvelope(data []byte, passphrase string) ([]byte, error) {
	if strings.TrimSpace(passphrase) == "" {
		return nil, errors.New("解密云同步主密码不能为空")
	}
	const headerLen = 8 + 16 + 12
	if len(data) <= headerLen || !bytes.Equal(data[:8], envelopeMagic) {
		return nil, errors.New("远端同步文件格式无效或已损坏")
	}
	salt := data[8:24]
	nonce := data[24:36]
	ciphertext := data[36:]

	key := deriveKey(passphrase, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, envelopeMagic)
	if err != nil {
		return nil, errors.New("云同步解密失败：主密码错误或文件被篡改")
	}
	return plain, nil
}

// deriveKey performs 100,000 iterated SHA-256 stretching rounds (std-lib only, zero external deps).
func deriveKey(passphrase string, salt []byte) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(passphrase))
	sum := h.Sum(nil)
	for i := 0; i < 100000; i++ {
		h.Reset()
		h.Write(sum)
		h.Write(salt)
		sum = h.Sum(sum[:0])
	}
	return sum
}

func resolveWebDAVTargetURL(cfg config.WebDAVSyncConfig) (string, error) {
	base := strings.TrimSpace(cfg.URL)
	if base == "" {
		return "", errors.New("WebDAV 服务器地址不能为空")
	}
	remoteFile := strings.TrimSpace(cfg.RemoteFile)
	if remoteFile == "" {
		remoteFile = "myproxifier-sync.enc"
	}
	if strings.HasSuffix(strings.ToLower(base), ".enc") || strings.HasSuffix(strings.ToLower(base), ".yaml") {
		return base, nil
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(remoteFile, "/"), nil
}

// PushWebDAV encrypts yamlBytes and uploads them to the configured WebDAV endpoint via HTTP PUT.
func PushWebDAV(ctx context.Context, cfg config.WebDAVSyncConfig, yamlBytes []byte, dialer proxy.Dialer) error {
	targetURL, err := resolveWebDAVTargetURL(cfg)
	if err != nil {
		return err
	}
	encrypted, err := EncryptEnvelope(yamlBytes, cfg.Passphrase)
	if err != nil {
		return err
	}
	client := newSyncHTTPClient(dialer)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(encrypted))
	if err != nil {
		return err
	}
	if cfg.Username != "" {
		req.SetBasicAuth(cfg.Username, cfg.Password)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "MyProxifier-Sync")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("上传 WebDAV 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("WebDAV 返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// PullWebDAV downloads the encrypted profile envelope from WebDAV and decrypts it back into YAML bytes.
func PullWebDAV(ctx context.Context, cfg config.WebDAVSyncConfig, dialer proxy.Dialer) ([]byte, error) {
	targetURL, err := resolveWebDAVTargetURL(cfg)
	if err != nil {
		return nil, err
	}
	client := newSyncHTTPClient(dialer)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	if cfg.Username != "" {
		req.SetBasicAuth(cfg.Username, cfg.Password)
	}
	req.Header.Set("User-Agent", "MyProxifier-Sync")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取 WebDAV 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("WebDAV 返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	encBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, err
	}
	return DecryptEnvelope(encBytes, cfg.Passphrase)
}

func newSyncHTTPClient(dialer proxy.Dialer) *http.Client {
	tr := &http.Transport{
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if dialer != nil {
		tr.DialContext = dialer.DialContext
	}
	return &http.Client{
		Transport: tr,
		Timeout:   25 * time.Second,
	}
}
