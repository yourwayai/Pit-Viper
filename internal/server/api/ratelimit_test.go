package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientIP(t *testing.T) {
	cases := []struct {
		name       string
		remoteAddr string
		xff        string
		xri        string
		want       string
	}{
		{"public peer ignores forwarded headers", "203.0.113.10:4321", "1.1.1.1", "2.2.2.2", "203.0.113.10"},
		{"private peer uses rightmost untrusted xff", "127.0.0.1:8080", "1.1.1.1, 198.51.100.7", "", "198.51.100.7"},
		{"spoofed leftmost xff is ignored", "127.0.0.1:8080", "6.6.6.6, 7.7.7.7, 198.51.100.7", "", "198.51.100.7"},
		{"trusted proxy hop is skipped", "10.0.0.5:9000", "198.51.100.9, 10.0.0.2", "", "198.51.100.9"},
		{"all-private chain falls back to leftmost", "10.0.0.5:9000", "10.0.0.9, 10.0.0.1", "", "10.0.0.9"},
		{"invalid xff entries are skipped", "127.0.0.1:8080", "not-an-ip, 198.51.100.11", "", "198.51.100.11"},
		{"x-real-ip fallback when xff absent", "127.0.0.1:8080", "", "198.51.100.12", "198.51.100.12"},
		{"invalid forwarded headers fall back to peer", "127.0.0.1:8080", "garbage", "garbage", "127.0.0.1"},
		{"unparseable remote addr", "bogus", "", "", "bogus"},
		{"empty remote addr", "", "", "", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.xri != "" {
				req.Header.Set("X-Real-IP", tc.xri)
			}
			if got := clientIP(req); got != tc.want {
				t.Fatalf("clientIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoginRateLimitNotBypassedBySpoofedXFF(t *testing.T) {
	h := NewRouter(Options{
		Store:          nil,
		AdminPassword:  "pw",
		LoginRateLimit: 2,
	})
	send := func(xff string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", nil)
		req.RemoteAddr = "127.0.0.1:5000"
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	// The real client is the right-most untrusted address; rotating the spoofed
	// left-most value must not grant fresh login attempts.
	for i := 0; i < 2; i++ {
		if code := send("192.0.2.1, 198.51.100.77"); code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d unexpectedly rate limited", i+1)
		}
	}
	if code := send("192.0.2.99, 198.51.100.77"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for spoofed XFF rotation, got %d", code)
	}
}
