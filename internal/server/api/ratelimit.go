package api

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type rateBucket struct {
	count   int
	resetAt time.Time
}

// ipRateLimiter enforces a fixed-window per-IP request limit with bounded map cleanup.
type ipRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string]rateBucket
}

func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	if limit <= 0 {
		limit = 60
	}
	if window <= 0 {
		window = time.Minute
	}
	return &ipRateLimiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string]rateBucket),
	}
}

// allow checks whether ip is within quota, returning (allowed, retryAfterSeconds).
func (l *ipRateLimiter) allow(ip string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) > 4096 {
		for k, b := range l.buckets {
			if !now.Before(b.resetAt) {
				delete(l.buckets, k)
			}
		}
	}

	b, exists := l.buckets[ip]
	if !exists || !now.Before(b.resetAt) {
		l.buckets[ip] = rateBucket{
			count:   1,
			resetAt: now.Add(l.window),
		}
		return true, 0
	}

	if b.count >= l.limit {
		retry := int(b.resetAt.Sub(now).Seconds()) + 1
		if retry < 1 {
			retry = 1
		}
		return false, retry
	}

	b.count++
	l.buckets[ip] = b
	return true, 0
}

func isTrustedProxyIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate()
}

// rightmostUntrustedForwardedFor returns the right-most address in X-Forwarded-For
// that is not a trusted (loopback/private) proxy, so a client-supplied left-most
// value cannot be used to rotate identities and bypass per-IP rate limits.
func rightmostUntrustedForwardedFor(xff string) (string, bool) {
	var ips []net.IP
	for _, part := range strings.Split(xff, ",") {
		cand := strings.TrimSpace(part)
		if parsed := net.ParseIP(cand); parsed != nil {
			ips = append(ips, parsed)
		}
	}
	if len(ips) == 0 {
		return "", false
	}
	for i := len(ips) - 1; i >= 0; i-- {
		if !isTrustedProxyIP(ips[i]) {
			return ips[i].String(), true
		}
	}
	// Entire chain is loopback/private: fall back to the original client entry.
	return ips[0].String(), true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	remoteIP := net.ParseIP(host)

	// Only trust proxy forwarding headers when the immediate peer is loopback or private.
	if remoteIP != nil && isTrustedProxyIP(remoteIP) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if ip, ok := rightmostUntrustedForwardedFor(xff); ok {
				return ip
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(xri); parsed != nil {
				return parsed.String()
			}
		}
	}
	if host == "" {
		return "unknown"
	}
	return host
}
