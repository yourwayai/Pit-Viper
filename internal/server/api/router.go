// Package api implements pit-viper-server HTTP routing across healthz, agent ingest, admin, and sanitized public endpoints.
package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
	"github.com/yourwayai/Pit-Viper/internal/server/alert"
	"github.com/yourwayai/Pit-Viper/internal/server/crypto"
	"github.com/yourwayai/Pit-Viper/internal/server/storage"
)

const (
	sessionCookieName    = "pit_viper_session"
	maxAdminPayloadBytes = 256 << 10 // 256 KiB
	publicCacheTTL       = 5 * time.Second
)

// ErrorDetail represents the unified API error payload.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ErrorEnvelope wraps all non-streaming JSON error responses.
type ErrorEnvelope struct {
	Error ErrorDetail `json:"error"`
}

// PublicProbeSummary is the strictly sanitized probe view exposed on the public status page.
type PublicProbeSummary struct {
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
}

// PublicNodeView is the strictly whitelisted DTO exposed by /api/v1/public/status.
// Sensitive fields (ID, IP, hostname, CPU model, container names, raw targets, absolute traffic bytes)
// are physically excluded from this struct.
type PublicNodeView struct {
	Alias          string               `json:"alias"`
	Region         string               `json:"region,omitempty"`
	Online         bool                 `json:"online"`
	Uptime24hPct   float64              `json:"uptime_24h_pct"`
	CPUPct         *float64             `json:"cpu_pct,omitempty"`
	MemPct         *float64             `json:"mem_pct,omitempty"`
	DiskPct        *float64             `json:"disk_pct,omitempty"`
	TrafficUsedPct *float64             `json:"traffic_used_pct,omitempty"`
	Probes         []PublicProbeSummary `json:"probes,omitempty"`
}

// PublicStatusResponse represents the sanitized response from GET /api/v1/public/status.
type PublicStatusResponse struct {
	SiteTitle    string           `json:"site_title"`
	Announcement string           `json:"announcement,omitempty"`
	Theme        string           `json:"theme"`
	Nodes        []PublicNodeView `json:"nodes"`
}

// Options configures the HTTP router.
type Options struct {
	WebFS           fs.FS
	Store           *storage.Store
	Cipher          *crypto.Cipher
	AdminPassword   string
	NonceStore      *protocol.NonceStore
	AlertDispatcher *alert.Dispatcher
	LoginRateLimit  int
	PublicRateLimit int
	PublicEnabled   bool
	PublicStatus    PublicStatusResponse
}

type publicCacheState struct {
	mu      sync.RWMutex
	valid   bool
	expires time.Time
	enabled bool
	resp    PublicStatusResponse
}

type server struct {
	opts            Options
	adminPassHash   [32]byte
	nonceStore      *protocol.NonceStore
	alertDispatcher *alert.Dispatcher
	loginLimiter    *ipRateLimiter
	publicLimiter   *ipRateLimiter
	publicCache     publicCacheState
	streams         *liveStreamHub
	now             func() time.Time
}

// NewRouter builds the unified HTTP handler for pit-viper-server.
func NewRouter(opts Options) http.Handler {
	nonces := opts.NonceStore
	if nonces == nil {
		nonces = protocol.NewNonceStore(protocol.NonceTTL)
	}
	loginLimit := opts.LoginRateLimit
	if loginLimit <= 0 {
		loginLimit = 10
	}
	pubLimit := opts.PublicRateLimit
	if pubLimit <= 0 {
		pubLimit = 60
	}
	dispatcher := opts.AlertDispatcher
	if dispatcher == nil {
		dispatcher = alert.NewDispatcher()
	}

	s := &server{
		opts:            opts,
		adminPassHash:   sha256.Sum256([]byte(opts.AdminPassword)),
		nonceStore:      nonces,
		alertDispatcher: dispatcher,
		loginLimiter:    newIPRateLimiter(loginLimit, time.Minute),
		publicLimiter:   newIPRateLimiter(pubLimit, time.Minute),
		now:             time.Now,
		streams:         newLiveStreamHub(),
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Agent ingest routes
	mux.HandleFunc("POST /agent/report", s.handleAgentReport)
	mux.HandleFunc("GET /agent/ws", s.handleAgentWebSocket)
	mux.HandleFunc("GET /api/v1/admin/nodes/{id}/stream", s.requireAdmin(s.handleNodeStream))
	mux.HandleFunc("/agent/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "agent hmac authentication required")
	})

	// Admin auth routes
	mux.HandleFunc("POST /api/v1/admin/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/admin/auth/logout", s.requireAdmin(s.handleLogout))
	mux.HandleFunc("GET /api/v1/admin/auth/me", s.requireAdmin(s.handleMe))

	// Admin node & config routes
	mux.HandleFunc("GET /api/v1/admin/api-keys", s.requireAdmin(s.handleListAPIKeys))
	mux.HandleFunc("POST /api/v1/admin/api-keys", s.requireAdmin(s.handleCreateAPIKey))
	mux.HandleFunc("DELETE /api/v1/admin/api-keys/{id}", s.requireAdmin(s.handleDeleteAPIKey))
	mux.HandleFunc("GET /api/v1/admin/nodes", s.requireAdmin(s.handleListNodes))
	mux.HandleFunc("POST /api/v1/admin/nodes", s.requireAdmin(s.handleCreateNode))
	mux.HandleFunc("PATCH /api/v1/admin/nodes/{id}", s.requireAdmin(s.handlePatchNode))
	mux.HandleFunc("POST /api/v1/admin/nodes/{id}/rotate-secret", s.requireAdmin(s.handleRotateNodeSecret))
	mux.HandleFunc("DELETE /api/v1/admin/nodes/{id}", s.requireAdmin(s.handleDeleteNode))
	mux.HandleFunc("GET /api/v1/admin/nodes/{id}/metrics", s.requireAdmin(s.handleNodeMetrics))
	mux.HandleFunc("GET /api/v1/admin/probes", s.requireAdmin(s.handleListProbes))
	mux.HandleFunc("POST /api/v1/admin/probes", s.requireAdmin(s.handleCreateProbe))
	mux.HandleFunc("PATCH /api/v1/admin/probes/{id}", s.requireAdmin(s.handlePatchProbe))
	mux.HandleFunc("DELETE /api/v1/admin/probes/{id}", s.requireAdmin(s.handleDeleteProbe))
	mux.HandleFunc("GET /api/v1/admin/probes/{id}/results", s.requireAdmin(s.handleProbeResults))
	mux.HandleFunc("GET /api/v1/admin/alerts/channels", s.requireAdmin(s.handleListAlertChannels))
	mux.HandleFunc("POST /api/v1/admin/alerts/channels", s.requireAdmin(s.handleCreateAlertChannel))
	mux.HandleFunc("PATCH /api/v1/admin/alerts/channels/{id}", s.requireAdmin(s.handlePatchAlertChannel))
	mux.HandleFunc("DELETE /api/v1/admin/alerts/channels/{id}", s.requireAdmin(s.handleDeleteAlertChannel))
	mux.HandleFunc("POST /api/v1/admin/alerts/channels/{id}/test", s.requireAdmin(s.handleTestAlertChannel))
	mux.HandleFunc("GET /api/v1/admin/alerts/rules", s.requireAdmin(s.handleListAlertRules))
	mux.HandleFunc("POST /api/v1/admin/alerts/rules", s.requireAdmin(s.handleCreateAlertRule))
	mux.HandleFunc("PATCH /api/v1/admin/alerts/rules/{id}", s.requireAdmin(s.handlePatchAlertRule))
	mux.HandleFunc("DELETE /api/v1/admin/alerts/rules/{id}", s.requireAdmin(s.handleDeleteAlertRule))
	mux.HandleFunc("GET /api/v1/admin/alerts/events", s.requireAdmin(s.handleListAlertEvents))
	mux.HandleFunc("POST /api/v1/admin/system/backup", s.requireAdmin(s.handleSystemBackup))
	mux.HandleFunc("GET /api/v1/ro/nodes", s.requireReadOnlyKey(s.handleReadOnlyNodes))
	mux.HandleFunc("GET /api/v1/ro/nodes/{id}/metrics", s.requireReadOnlyKey(s.handleReadOnlyNodeMetrics))
	mux.HandleFunc("/api/v1/ro/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "read-only resource not found")
	})
	mux.HandleFunc("GET /api/v1/admin/public-config", s.requireAdmin(s.handleGetPublicConfig))
	mux.HandleFunc("PATCH /api/v1/admin/public-config", s.requireAdmin(s.handlePatchPublicConfig))

	mux.HandleFunc("/api/v1/admin/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "admin authentication required")
	})

	// Sanitized public routes
	mux.HandleFunc("GET /api/v1/public/status", s.handlePublicStatus)
	mux.HandleFunc("/api/v1/public/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "public resource not found")
	})

	if opts.WebFS != nil {
		fileServer := http.FileServer(http.FS(opts.WebFS))
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/agent/") {
				writeError(w, http.StatusNotFound, "NOT_FOUND", "endpoint not found")
				return
			}
			fileServer.ServeHTTP(w, r)
		})
	}

	return withSecurityHeaders(mux)
}

func (s *server) invalidatePublicCache() {
	s.publicCache.mu.Lock()
	s.publicCache.valid = false
	s.publicCache.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, ErrorEnvelope{
		Error: ErrorDetail{
			Code:    code,
			Message: message,
		},
	})
}

func readLimitedJSON(r *http.Request, limit int64, dst any) (int, string, string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return http.StatusBadRequest, "INVALID_ARGUMENT", "failed to read request body"
	}
	if int64(len(body)) > limit {
		return http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "request payload exceeds limit"
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return http.StatusBadRequest, "INVALID_ARGUMENT", "malformed json payload"
	}
	return 0, "", ""
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
