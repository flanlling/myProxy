//go:build windows

package config

import (
	"encoding/base64"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

const dpapiPrefix = "dpapi:"

var (
	crypt32              = syscall.NewLazyDLL("crypt32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData = crypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = crypt32.NewProc("CryptUnprotectData")
	procLocalFree        = kernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func bytesToBlob(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{
		cbData: uint32(len(b)),
		pbData: &b[0],
	}
}

func blobToBytes(b *dataBlob) []byte {
	if b == nil || b.cbData == 0 || b.pbData == nil {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

// EncryptSecret encrypts a plaintext credential using Windows DPAPI (current user scope).
func EncryptSecret(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, dpapiPrefix) {
		return plain, nil
	}
	in := bytesToBlob([]byte(plain))
	var out dataBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(in)),
		0,
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return "", fmt.Errorf("CryptProtectData failed: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return dpapiPrefix + base64.StdEncoding.EncodeToString(blobToBytes(&out)), nil
}

// DecryptSecret decrypts a dpapi-prefixed credential; plaintext values pass through unchanged.
func DecryptSecret(val string) (string, error) {
	if val == "" || !strings.HasPrefix(val, dpapiPrefix) {
		return val, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(val, dpapiPrefix))
	if err != nil {
		return "", fmt.Errorf("invalid dpapi base64: %w", err)
	}
	in := bytesToBlob(raw)
	var out dataBlob
	r, _, callErr := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(in)),
		0,
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return "", fmt.Errorf("CryptUnprotectData failed: %w", callErr)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return string(blobToBytes(&out)), nil
}
