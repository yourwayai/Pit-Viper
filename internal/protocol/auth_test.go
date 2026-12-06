package protocol

import (
	"errors"
	"testing"
	"time"
)

func TestHMACAndReplayProtection(t *testing.T) {
	secret := []byte("super-secret-agent-key")
	now := time.Unix(1764932400, 0)
	nonce := "0123456789abcdef0123456789abcdef"
	body := []byte(`{"v":1,"type":"metric_report"}`)

	canonical := CanonicalString("POST", "/agent/report", "node_01", now.Unix(), nonce, body)
	sig := Sign(secret, canonical)

	if err := VerifySignature(secret, canonical, sig); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}
	if err := VerifySignature([]byte("wrong"), canonical, sig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	if err := ValidateTimestamp(now.Add(61*time.Second).Unix(), now); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew for +61s, got %v", err)
	}
	if err := ValidateTimestamp(now.Add(-60*time.Second).Unix(), now); err != nil {
		t.Fatalf("expected -60s to be accepted, got %v", err)
	}

	store := NewNonceStore(NonceTTL)
	if err := store.CheckAndRecord("node_01", nonce, now); err != nil {
		t.Fatalf("expected first nonce check to pass, got %v", err)
	}
	if err := store.CheckAndRecord("node_01", nonce, now.Add(30*time.Second)); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected within TTL, got %v", err)
	}
	if err := store.CheckAndRecord("node_01", nonce, now.Add(NonceTTL+time.Second)); err != nil {
		t.Fatalf("expected nonce after TTL to succeed, got %v", err)
	}
}
