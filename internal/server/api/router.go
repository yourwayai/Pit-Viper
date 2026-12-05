// Package api implements pit-viper-server HTTP routing across healthz, agent ingest, admin, and sanitized public endpoints.
package api

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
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
	WebFS         fs.FS
	PublicEnabled bool
	PublicStatus  PublicStatusResponse
}

// NewRouter builds the unified HTTP handler for pit-viper-server.
func NewRouter(opts Options) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/agent/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "agent hmac authentication required")
	})

	mux.HandleFunc("/api/v1/admin/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "admin authentication required")
	})

	mux.HandleFunc("GET /api/v1/public/status", func(w http.ResponseWriter, _ *http.Request) {
		if !opts.PublicEnabled {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "public status page is disabled")
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=10")
		writeJSON(w, http.StatusOK, opts.PublicStatus)
	})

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

	return mux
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
