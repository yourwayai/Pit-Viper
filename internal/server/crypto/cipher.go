// Package crypto provides AES-256-GCM authenticated encryption for stored secrets.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const KeySize = 32

var (
	// ErrInvalidKey indicates the AES-256 key is malformed or has the wrong length.
	ErrInvalidKey = errors.New("invalid master key: expected 32 bytes (64 hex chars)")
	// ErrCiphertextTooShort indicates the sealed payload is shorter than the GCM nonce.
	ErrCiphertextTooShort = errors.New("ciphertext shorter than nonce size")
)

// Cipher seals and opens secrets using AES-256-GCM.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher constructs an AES-256-GCM cipher from a 32-byte key.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// NewCipherFromHex parses a 64-character hex key and constructs a Cipher.
func NewCipherFromHex(hexKey string) (*Cipher, error) {
	key, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return NewCipher(key)
}

// LoadOrCreateMasterKey loads a hex-encoded master key from envValue if non-empty,
// otherwise reads or atomically initializes keyPath with 0600 permissions.
func LoadOrCreateMasterKey(envValue, keyPath string) (*Cipher, error) {
	if strings.TrimSpace(envValue) != "" {
		return NewCipherFromHex(envValue)
	}

	if data, err := os.ReadFile(keyPath); err == nil {
		return NewCipherFromHex(string(data))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read master key %s: %w", keyPath, err)
	}

	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		return nil, err
	}
	raw := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	hexStr := hex.EncodeToString(raw)
	if err := os.WriteFile(keyPath, []byte(hexStr+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write master key %s: %w", keyPath, err)
	}
	return NewCipher(raw)
}

// Seal encrypts plaintext and authenticates aad, returning nonce || ciphertext.
func (c *Cipher) Seal(plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return c.aead.Seal(nonce, nonce, plaintext, aad), nil
}

// Open verifies aad and decrypts a nonce || ciphertext payload produced by Seal.
func (c *Cipher) Open(sealed, aad []byte) ([]byte, error) {
	ns := c.aead.NonceSize()
	if len(sealed) < ns {
		return nil, ErrCiphertextTooShort
	}
	nonce, ct := sealed[:ns], sealed[ns:]
	return c.aead.Open(nil, nonce, ct, aad)
}
