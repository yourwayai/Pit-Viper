package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/yourwayai/Pit-Viper/internal/server/storage"
)

type createAPIKeyRequest struct {
	Name string `json:"name"`
}

func (s *server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.opts.Store.ListAPIKeys(r.Context())
	if err != nil {
		writeError(w, 500, "INTERNAL", "failed to list API keys")
		return
	}
	writeJSON(w, 200, map[string]any{"keys": keys})
}

func (s *server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req createAPIKeyRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 80 {
		writeError(w, 400, "INVALID_ARGUMENT", "name must be 1 to 80 characters")
		return
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		writeError(w, 500, "INTERNAL", "failed to generate API key")
		return
	}
	token := "pv_ro_" + base64.RawURLEncoding.EncodeToString(secret[:])
	hash := sha256.Sum256([]byte(token))
	id, err := randomHex(16)
	if err != nil {
		writeError(w, 500, "INTERNAL", "failed to generate API key ID")
		return
	}
	rec := storage.APIKeyRecord{ID: id, Name: req.Name, Prefix: token[:14], TokenHash: hex.EncodeToString(hash[:]), CreatedTS: s.now().Unix()}
	if err = s.opts.Store.CreateAPIKey(r.Context(), rec); err != nil {
		writeError(w, 500, "INTERNAL", "failed to save API key")
		return
	}
	writeJSON(w, 201, map[string]any{"key": rec, "token": token})
}

func (s *server) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	err := s.opts.Store.DeleteAPIKey(r.Context(), r.PathValue("id"))
	if errors.Is(err, storage.ErrAPIKeyNotFound) {
		writeError(w, 404, "NOT_FOUND", "API key not found")
		return
	}
	if err != nil {
		writeError(w, 500, "INTERNAL", "failed to delete API key")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) requireReadOnlyKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.opts.Store == nil {
			writeError(w, 503, "UNAVAILABLE", "read-only API is unavailable")
			return
		}
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !strings.HasPrefix(parts[1], "pv_ro_") {
			writeError(w, 401, "UNAUTHORIZED", "valid pv_ro_ bearer token required")
			return
		}
		sum := sha256.Sum256([]byte(parts[1]))
		ok, err := s.opts.Store.ValidateAPIKey(r.Context(), hex.EncodeToString(sum[:]))
		if err != nil {
			writeError(w, 500, "INTERNAL", "failed to validate API key")
			return
		}
		if !ok {
			writeError(w, 401, "UNAUTHORIZED", "invalid API key")
			return
		}
		next(w, r)
	}
}

func (s *server) handleReadOnlyNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.opts.Store.ListNodesWithLatest(r.Context(), s.now())
	if err != nil {
		writeError(w, 500, "INTERNAL", "failed to list nodes")
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": nodes})
}

func (s *server) handleReadOnlyNodeMetrics(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.opts.Store.GetNodeByID(r.Context(), id); errors.Is(err, storage.ErrNodeNotFound) {
		writeError(w, 404, "NOT_FOUND", "node not found")
		return
	} else if err != nil {
		writeError(w, 500, "INTERNAL", "failed to load node")
		return
	}
	now := s.now().Unix()
	from, to := now-3600, now
	for key, dst := range map[string]*int64{"from": &from, "to": &to} {
		if raw := r.URL.Query().Get(key); raw != "" {
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				writeError(w, 400, "INVALID_ARGUMENT", "from and to must be unix timestamps")
				return
			}
			*dst = v
		}
	}
	if from > to || to-from > 365*24*60*60 {
		writeError(w, 400, "INVALID_ARGUMENT", "invalid range; maximum is 365 days")
		return
	}
	span := r.URL.Query().Get("span")
	if span == "" {
		span = storage.HistoryAuto
	}
	points, err := s.opts.Store.QueryNodeMetricsSpan(r.Context(), id, from, to, now, span)
	if err != nil {
		writeError(w, 400, "INVALID_ARGUMENT", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"node_id": id, "span": span, "metrics": points})
}
