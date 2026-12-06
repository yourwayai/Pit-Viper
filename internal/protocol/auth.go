package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// HeaderNodeID identifies the reporting node.
	HeaderNodeID = "X-PitViper-Node-ID"
	// HeaderTimestamp carries the Unix epoch seconds of the request.
	HeaderTimestamp = "X-PitViper-Timestamp"
	// HeaderNonce carries a 16-32 byte hex random value for replay protection.
	HeaderNonce = "X-PitViper-Nonce"
	// HeaderSignature carries the lowercase hex HMAC-SHA256 digest.
	HeaderSignature = "X-PitViper-Signature"

	// MaxClockSkew defines the permitted +/- clock drift window.
	MaxClockSkew = 60 * time.Second
	// NonceTTL defines the replay-protection retention duration.
	NonceTTL = 120 * time.Second
)

var (
	// ErrInvalidSignature indicates the HMAC digest failed verification.
	ErrInvalidSignature = errors.New("invalid hmac signature")
	// ErrClockSkew indicates the request timestamp is outside the allowed window.
	ErrClockSkew = errors.New("timestamp outside allowed clock skew window")
	// ErrInvalidNonce indicates a malformed nonce header.
	ErrInvalidNonce = errors.New("invalid nonce format")
	// ErrReplayDetected indicates the nonce was already seen within NonceTTL.
	ErrReplayDetected = errors.New("nonce replay detected")
)

// CanonicalString constructs the signed payload string:
// METHOD\nPATH\nNODE_ID\nTIMESTAMP\nNONCE\nHEX(SHA256(BODY))
func CanonicalString(method, path, nodeID string, ts int64, nonce string, body []byte) string {
	bodySum := sha256.Sum256(body)
	return strings.Join([]string{
		strings.ToUpper(method),
		path,
		nodeID,
		strconv.FormatInt(ts, 10),
		nonce,
		hex.EncodeToString(bodySum[:]),
	}, "\n")
}

// Sign computes lowercase hex HMAC-SHA256 over the canonical string.
func Sign(secret []byte, canonical string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature validates a lowercase hex HMAC-SHA256 signature in constant time.
func VerifySignature(secret []byte, canonical, signatureHex string) error {
	provided, err := hex.DecodeString(signatureHex)
	if err != nil {
		return fmt.Errorf("%w: malformed hex", ErrInvalidSignature)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonical))
	expected := mac.Sum(nil)
	if !hmac.Equal(provided, expected) {
		return ErrInvalidSignature
	}
	return nil
}

// ValidateTimestamp checks that ts is within MaxClockSkew of now.
func ValidateTimestamp(ts int64, now time.Time) error {
	reqTime := time.Unix(ts, 0)
	diff := now.Sub(reqTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxClockSkew {
		return ErrClockSkew
	}
	return nil
}

// NonceStore tracks recently seen (nodeID, nonce) pairs to prevent replay attacks.
type NonceStore struct {
	mu      sync.Mutex
	entries map[string]time.Time
	ttl     time.Duration
}

// NewNonceStore creates an in-memory nonce replay cache with the given TTL.
func NewNonceStore(ttl time.Duration) *NonceStore {
	if ttl <= 0 {
		ttl = NonceTTL
	}
	return &NonceStore{
		entries: make(map[string]time.Time),
		ttl:     ttl,
	}
}

// Prune removes expired nonce entries to keep memory bounded during idle periods.
func (s *NonceStore) Prune(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, exp := range s.entries {
		if !now.Before(exp) {
			delete(s.entries, k)
		}
	}
}

// CheckAndRecord validates the nonce format and rejects duplicates within TTL.
func (s *NonceStore) CheckAndRecord(nodeID, nonce string, now time.Time) error {
	if len(nonce) < 32 || len(nonce) > 64 {
		return ErrInvalidNonce
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		return ErrInvalidNonce
	}

	key := nodeID + ":" + nonce

	s.mu.Lock()
	defer s.mu.Unlock()

	for k, exp := range s.entries {
		if !now.Before(exp) {
			delete(s.entries, k)
		}
	}

	if exp, exists := s.entries[key]; exists && now.Before(exp) {
		return ErrReplayDetected
	}
	s.entries[key] = now.Add(s.ttl)
	return nil
}
