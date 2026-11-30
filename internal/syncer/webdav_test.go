package syncer

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptEnvelopeRoundtrip(t *testing.T) {
	plain := []byte("version: '1.0'\ngeneral:\n  tun_name: MyProxifier\n")
	enc, err := EncryptEnvelope(plain, "my-master-passphrase")
	if err != nil {
		t.Fatalf("EncryptEnvelope failed: %v", err)
	}
	if bytes.Contains(enc, []byte("MyProxifier")) {
		t.Fatal("plaintext leaked into encrypted envelope")
	}

	got, err := DecryptEnvelope(enc, "my-master-passphrase")
	if err != nil {
		t.Fatalf("DecryptEnvelope failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypted mismatch: got %q, want %q", string(got), string(plain))
	}

	if _, err := DecryptEnvelope(enc, "wrong-password"); err == nil {
		t.Fatal("expected error with wrong passphrase")
	}
}
