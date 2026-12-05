package crypto

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

func TestCipherSealOpenAndTamper(t *testing.T) {
	keyHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	c, err := NewCipherFromHex(keyHex)
	if err != nil {
		t.Fatalf("NewCipherFromHex failed: %v", err)
	}

	aad := []byte("node:node_01")
	plain := []byte("super-secret-hmac-key")
	sealed, err := c.Seal(plain, aad)
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	got, err := c.Open(sealed, aad)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch: got %q, want %q", got, plain)
	}

	// Tampered ciphertext must fail authentication.
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := c.Open(tampered, aad); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}

	// Wrong AAD must fail authentication.
	if _, err := c.Open(sealed, []byte("node:node_02")); err == nil {
		t.Fatal("expected wrong AAD to fail")
	}

	if _, err := NewCipher([]byte("short")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey, got %v", err)
	}
}

func TestLoadOrCreateMasterKeyPersistence(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), ".master_key")

	c1, err := LoadOrCreateMasterKey("", keyPath)
	if err != nil {
		t.Fatalf("create master key: %v", err)
	}
	sealed, err := c1.Seal([]byte("token"), []byte("channel"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	// Reloading from disk must decrypt data sealed by the initial instance.
	c2, err := LoadOrCreateMasterKey("", keyPath)
	if err != nil {
		t.Fatalf("reload master key: %v", err)
	}
	plain, err := c2.Open(sealed, []byte("channel"))
	if err != nil || string(plain) != "token" {
		t.Fatalf("reload decrypt mismatch: %q, err=%v", plain, err)
	}
}
