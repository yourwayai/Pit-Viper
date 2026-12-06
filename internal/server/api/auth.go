package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strconv"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/server/storage"
)

type contextKey string

const sessionContextKey contextKey = "admin_session"

const (
	defaultAdminUserID   = "admin"
	defaultAdminUsername = "admin"
	sessionDuration      = 7 * 24 * time.Hour
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !verifySameOrigin(r) {
		writeError(w, http.StatusForbidden, "ORIGIN_MISMATCH", "cross-origin login request rejected")
		return
	}

	now := s.now()
	if allowed, retryAfter := s.loginLimiter.allow(clientIP(r), now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many login attempts, retry later")
		return
	}

	if s.opts.Store == nil || s.opts.AdminPassword == "" {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "authentication store not configured")
		return
	}

	var req loginRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}

	if req.Username != "" && req.Username != defaultAdminUsername {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid credentials")
		return
	}

	candidateHash := sha256.Sum256([]byte(req.Password))
	if subtle.ConstantTimeCompare(candidateHash[:], s.adminPassHash[:]) != 1 {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid credentials")
		return
	}

	sid, err := randomHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to generate session")
		return
	}
	csrf, err := randomHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to generate csrf token")
		return
	}

	if err := s.opts.Store.CreateSession(r.Context(), storage.SessionRecord{
		ID:        sid,
		UserID:    defaultAdminUserID,
		CSRFToken: csrf,
		ExpiresTS: now.Add(sessionDuration).Unix(),
		CreatedTS: now.Unix(),
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to persist session")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/",
		Expires:  now.Add(sessionDuration),
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"subject_type":  "admin",
		"csrf_token":    csrf,
	})
}

func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, ok := sessionFromContext(r.Context())
	if ok && s.opts.Store != nil {
		_ = s.opts.Store.DeleteSession(r.Context(), sess.ID)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, ok := sessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "admin session required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"subject_type":  "admin",
		"csrf_token":    sess.CSRFToken,
	})
}

func (s *server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.opts.Store == nil {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "admin authentication required")
			return
		}
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "admin session required")
			return
		}
		sess, found, err := s.opts.Store.GetSession(r.Context(), cookie.Value, s.now().Unix())
		if err != nil || !found {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid or expired session")
			return
		}

		// Require same-origin and CSRF token on mutating requests.
		switch r.Method {
		case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
			if !verifySameOrigin(r) {
				writeError(w, http.StatusForbidden, "ORIGIN_MISMATCH", "cross-origin mutation rejected")
				return
			}
			provided := r.Header.Get("X-CSRF-Token")
			if subtle.ConstantTimeCompare([]byte(provided), []byte(sess.CSRFToken)) != 1 {
				writeError(w, http.StatusForbidden, "CSRF_MISMATCH", "missing or invalid CSRF token")
				return
			}
		}

		ctx := context.WithValue(r.Context(), sessionContextKey, sess)
		next(w, r.WithContext(ctx))
	}
}

func sessionFromContext(ctx context.Context) (storage.SessionRecord, bool) {
	sess, ok := ctx.Value(sessionContextKey).(storage.SessionRecord)
	return sess, ok
}
