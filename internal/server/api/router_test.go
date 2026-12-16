package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
	"github.com/yourwayai/Pit-Viper/internal/server/crypto"
	"github.com/yourwayai/Pit-Viper/internal/server/storage"
)

func newTestRouterWithStore(t *testing.T) (http.Handler, *storage.Store, *crypto.Cipher) {
	t.Helper()
	ctx := context.Background()
	s, err := storage.Open(ctx, filepath.Join(t.TempDir(), "api.db"), storage.Options{
		BatchSize:     1,
		FlushInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	if err := s.EnsureAdminUser(ctx, defaultAdminUserID, defaultAdminUsername, "managed"); err != nil {
		t.Fatalf("ensure admin user: %v", err)
	}
	c, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	h := NewRouter(Options{
		Store:         s,
		Cipher:        c,
		AdminPassword: "test-admin-password",
	})
	return h, s, c
}

func loginTestAdmin(t *testing.T, h http.Handler) (*http.Cookie, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", strings.NewReader(`{"username":"admin","password":"test-admin-password"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == sessionCookieName {
			return ck, body.CSRFToken
		}
	}
	t.Fatal("missing session cookie")
	return nil, ""
}

func TestHealthzAndPublicDisabled(t *testing.T) {
	h := NewRouter(Options{PublicEnabled: false})

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != `{"status":"ok"}` {
		t.Fatalf("unexpected /healthz body: %s", rec.Body.String())
	}

	pubReq := httptest.NewRequest(http.MethodGet, "/api/v1/public/status", nil)
	pubRec := httptest.NewRecorder()
	h.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when public page disabled, got %d", pubRec.Code)
	}
}

func TestReadOnlyAPIKeyLifecycle(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/api-keys", strings.NewReader(`{"name":"integration"}`))
	req.AddCookie(cookie)
	req.Header.Set("X-CSRF-Token", csrf)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create key: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Key   storage.APIKeyRecord `json:"key"`
		Token string               `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(body.Token, "pv_ro_") {
		t.Fatalf("unexpected token prefix %q", body.Token)
	}
	read := httptest.NewRequest(http.MethodGet, "/api/v1/ro/nodes", nil)
	read.Header.Set("Authorization", "Bearer "+body.Token)
	readRec := httptest.NewRecorder()
	h.ServeHTTP(readRec, read)
	if readRec.Code != http.StatusOK {
		t.Fatalf("read endpoint: %d %s", readRec.Code, readRec.Body.String())
	}
	write := httptest.NewRequest(http.MethodPost, "/api/v1/ro/nodes", strings.NewReader(`{}`))
	write.Header.Set("Authorization", "Bearer "+body.Token)
	writeRec := httptest.NewRecorder()
	h.ServeHTTP(writeRec, write)
	if writeRec.Code == http.StatusOK {
		t.Fatal("read-only token unexpectedly authorized a write method")
	}
	revoke := httptest.NewRequest(http.MethodDelete, "/api/v1/admin/api-keys/"+body.Key.ID, nil)
	revoke.AddCookie(cookie)
	revoke.Header.Set("X-CSRF-Token", csrf)
	revokeRec := httptest.NewRecorder()
	h.ServeHTTP(revokeRec, revoke)
	if revokeRec.Code != http.StatusNoContent {
		t.Fatalf("revoke key: %d %s", revokeRec.Code, revokeRec.Body.String())
	}
	again := httptest.NewRecorder()
	h.ServeHTTP(again, read)
	if again.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key status=%d", again.Code)
	}
}

func TestAdminAuthNodeLifecycleAndAgentIngest(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)

	// Wrong password -> 401
	badLogin := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badLogin)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", badRec.Code)
	}

	cookie, csrf := loginTestAdmin(t, h)

	// Missing CSRF on POST -> 403
	noCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(`{"name":"vps-1"}`))
	noCSRF.AddCookie(cookie)
	noCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(noCSRFRec, noCSRF)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", noCSRFRec.Code)
	}

	// Create node -> 201 with generated node ID and secret
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(`{"name":"tokyo-vps","billing_reset_day":5,"traffic_quota_bytes":1073741824,"public_enabled":true,"public_alias":"tokyo-edge","public_region":"JP"}`))
	createReq.AddCookie(cookie)
	createReq.Header.Set("X-CSRF-Token", csrf)
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create node, got %d: %s", createRec.Code, createRec.Body.String())
	}

	var created struct {
		ID          string `json:"id"`
		AgentSecret string `json:"agent_secret"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created node: %v", err)
	}
	if created.ID == "" || created.AgentSecret == "" {
		t.Fatalf("expected generated id and secret, got %+v", created)
	}

	// Send signed metric_report from agent
	now := time.Now().Unix()
	payloadBytes, _ := json.Marshal(protocol.MetricReportPayload{
		TS:             now,
		OSInfo:         "Debian 13 / amd64",
		CPUCores:       4,
		CPUAvgPct:      24.5,
		CPUMaxPct:      48.0,
		MemAvgPct:      52.1,
		MemMaxPct:      53.0,
		MemTotalBytes:  8 << 30,
		DiskAvgPct:     31.0,
		DiskMaxPct:     31.0,
		DiskTotalBytes: 20 << 30,
		Load1Avg:       0.35,
		RawRxBytes:     1000,
		RawTxBytes:     2000,
	})
	envBytes, _ := json.Marshal(protocol.Envelope{
		Version: protocol.ProtocolVersion,
		Type:    protocol.MsgMetricReport,
		TS:      now,
		Payload: payloadBytes,
	})

	nonce := "0123456789abcdef0123456789abcdef"
	canonical := protocol.CanonicalString(http.MethodPost, "/agent/report", created.ID, now, nonce, envBytes)
	sig := protocol.Sign([]byte(created.AgentSecret), canonical)

	repReq := httptest.NewRequest(http.MethodPost, "/agent/report", bytes.NewReader(envBytes))
	repReq.Header.Set(protocol.HeaderNodeID, created.ID)
	repReq.Header.Set(protocol.HeaderTimestamp, strconv.FormatInt(now, 10))
	repReq.Header.Set(protocol.HeaderNonce, nonce)
	repReq.Header.Set(protocol.HeaderSignature, sig)
	repRec := httptest.NewRecorder()
	h.ServeHTTP(repRec, repReq)
	if repRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on signed /agent/report, got %d: %s", repRec.Code, repRec.Body.String())
	}

	// Replay same nonce -> 409 REPLAY_DETECTED
	repReplay := httptest.NewRequest(http.MethodPost, "/agent/report", bytes.NewReader(envBytes))
	repReplay.Header.Set(protocol.HeaderNodeID, created.ID)
	repReplay.Header.Set(protocol.HeaderTimestamp, strconv.FormatInt(now, 10))
	repReplay.Header.Set(protocol.HeaderNonce, nonce)
	repReplay.Header.Set(protocol.HeaderSignature, sig)
	repReplayRec := httptest.NewRecorder()
	h.ServeHTTP(repReplayRec, repReplay)
	if repReplayRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on replay, got %d: %s", repReplayRec.Code, repReplayRec.Body.String())
	}

	// Enable public status page & assert sanitized DTO contains no private fields
	pubPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/public-config", strings.NewReader(`{"enabled":true,"site_title":"My Nodes"}`))
	pubPatch.AddCookie(cookie)
	pubPatch.Header.Set("X-CSRF-Token", csrf)
	pubPatchRec := httptest.NewRecorder()
	h.ServeHTTP(pubPatchRec, pubPatch)
	if pubPatchRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on patch public-config, got %d", pubPatchRec.Code)
	}

	pubStatusReq := httptest.NewRequest(http.MethodGet, "/api/v1/public/status", nil)
	pubStatusRec := httptest.NewRecorder()
	h.ServeHTTP(pubStatusRec, pubStatusReq)
	if pubStatusRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on public status, got %d: %s", pubStatusRec.Code, pubStatusRec.Body.String())
	}
	pubBody := pubStatusRec.Body.String()
	if !strings.Contains(pubBody, `"tokyo-edge"`) {
		t.Fatalf("expected alias tokyo-edge in public status: %s", pubBody)
	}
	for _, forbidden := range []string{created.ID, "tokyo-vps", created.AgentSecret, "raw_rx_bytes", "used_rx_bytes", "mem_total_bytes", "disk_total_bytes", "cpu_cores", "os_info", "Debian 13", "hostname", "ip"} {
		if strings.Contains(pubBody, forbidden) {
			t.Fatalf("forbidden secret/field %q leaked in public response: %s", forbidden, pubBody)
		}
	}

	// Verify admin nodes returns hardware totals
	nodesReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/nodes", nil)
	nodesReq.AddCookie(cookie)
	nodesRec := httptest.NewRecorder()
	h.ServeHTTP(nodesRec, nodesReq)
	if nodesRec.Code != http.StatusOK || !strings.Contains(nodesRec.Body.String(), `"cpu_cores":4`) || !strings.Contains(nodesRec.Body.String(), `"mem_total_bytes":`) {
		t.Fatalf("expected hardware totals in admin nodes, got %d: %s", nodesRec.Code, nodesRec.Body.String())
	}

	// Verify admin metrics query returns persisted telemetry with snake_case JSON keys
	metricsReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/nodes/"+created.ID+"/metrics", nil)
	metricsReq.AddCookie(cookie)
	metricsRec := httptest.NewRecorder()
	h.ServeHTTP(metricsRec, metricsReq)
	mBody := metricsRec.Body.String()
	if metricsRec.Code != http.StatusOK || !strings.Contains(mBody, `"cpu_avg_pct":24.5`) || !strings.Contains(mBody, `"load1_avg":0.35`) {
		t.Fatalf("expected snake_case metrics with cpu_avg_pct=24.5 and load1_avg=0.35, got %d: %s", metricsRec.Code, mBody)
	}
}

func TestPublicStatusDTOSanitizationGolden(t *testing.T) {
	cpu := 12.5
	mem := 48.0
	h := NewRouter(Options{
		PublicEnabled: true,
		PublicStatus: PublicStatusResponse{
			SiteTitle: "Pit-Viper Status",
			Theme:     "dark",
			Nodes: []PublicNodeView{
				{
					Alias:        "tokyo-edge-1",
					Region:       "JP",
					Online:       true,
					Uptime24hPct: 99.95,
					CPUPct:       &cpu,
					MemPct:       &mem,
					Probes: []PublicProbeSummary{
						{Name: "Main API", OK: true, LatencyMS: 18},
					},
				},
			},
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/public/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body := rec.Body.String()
	var decoded map[string]any
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("invalid json: %v", err)
	}

	forbiddenKeys := []string{
		"hostname", "ip", "os_name", "arch", "cpu_model",
		"mem_total_bytes", "disk_total_bytes", "container_name",
		"target", "agent_secret",
	}
	for _, key := range forbiddenKeys {
		if strings.Contains(body, `"`+key+`"`) {
			t.Fatalf("forbidden key %q leaked in public response: %s", key, body)
		}
	}
}

func TestSecurityHeadersOriginCookieAndRateLimiting(t *testing.T) {
	ctx := context.Background()
	s, err := storage.Open(ctx, filepath.Join(t.TempDir(), "sec.db"), storage.Options{
		BatchSize:     1,
		FlushInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = s.Close() }()
	_ = s.EnsureAdminUser(ctx, defaultAdminUserID, defaultAdminUsername, "managed")
	c, _ := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	h := NewRouter(Options{
		Store:           s,
		Cipher:          c,
		AdminPassword:   "pass",
		LoginRateLimit:  2,
		PublicRateLimit: 3,
	})

	// 1. Security headers + HTTPS Secure cookie via X-Forwarded-Proto
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", strings.NewReader(`{"username":"admin","password":"pass"}`))
	loginReq.RemoteAddr = "198.51.100.10:1234"
	loginReq.Host = "monitor.example.com"
	loginReq.Header.Set("Origin", "https://monitor.example.com")
	loginReq.Header.Set("X-Forwarded-Proto", "https")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d", loginRec.Code)
	}
	if loginRec.Header().Get("X-Frame-Options") != "DENY" || loginRec.Header().Get("X-Content-Type-Options") != "nosniff" || loginRec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %+v", loginRec.Header())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].Secure {
		t.Fatalf("expected Secure cookie when X-Forwarded-Proto=https, got %+v", cookies)
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginBody)

	// 2. Cross-origin mutation rejected even with valid CSRF
	crossReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(`{"name":"n1"}`))
	crossReq.Host = "monitor.example.com"
	crossReq.Header.Set("Origin", "https://evil.example.com")
	crossReq.Header.Set("X-CSRF-Token", loginBody.CSRFToken)
	crossReq.AddCookie(cookies[0])
	crossRec := httptest.NewRecorder()
	h.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin mutation, got %d", crossRec.Code)
	}

	// 3. Login rate limit (limit=2): spoofed X-Forwarded-For from public RemoteAddr must NOT bypass
	bad1 := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
	bad1.RemoteAddr = "198.51.100.10:1235"
	bad1.Header.Set("X-Forwarded-For", "203.0.113.1")
	bad1Rec := httptest.NewRecorder()
	h.ServeHTTP(bad1Rec, bad1)
	if bad1Rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on 2nd login attempt, got %d", bad1Rec.Code)
	}

	bad2 := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
	bad2.RemoteAddr = "198.51.100.10:1236"
	bad2.Header.Set("X-Forwarded-For", "203.0.113.2")
	bad2Rec := httptest.NewRecorder()
	h.ServeHTTP(bad2Rec, bad2)
	if bad2Rec.Code != http.StatusTooManyRequests || bad2Rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 RATE_LIMITED with Retry-After on 3rd attempt, got %d", bad2Rec.Code)
	}

	// 4. Public cache invalidation & rate limit (limit=3)
	for i := range 3 {
		pubReq := httptest.NewRequest(http.MethodGet, "/api/v1/public/status", nil)
		pubReq.RemoteAddr = "198.51.100.20:4000"
		pubRec := httptest.NewRecorder()
		h.ServeHTTP(pubRec, pubReq)
		if pubRec.Code != http.StatusNotFound {
			t.Fatalf("attempt %d expected 404, got %d", i, pubRec.Code)
		}
	}
	pubLimited := httptest.NewRequest(http.MethodGet, "/api/v1/public/status", nil)
	pubLimited.RemoteAddr = "198.51.100.20:4001"
	pubLimitedRec := httptest.NewRecorder()
	h.ServeHTTP(pubLimitedRec, pubLimited)
	if pubLimitedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 4th public status call, got %d", pubLimitedRec.Code)
	}
}

func TestRotateNodeSecretInvalidatesOldSecret(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)

	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(`{"name":"rotate-vps"}`))
	createReq.AddCookie(cookie)
	createReq.Header.Set("X-CSRF-Token", csrf)
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	var created struct {
		ID          string `json:"id"`
		AgentSecret string `json:"agent_secret"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)

	rotReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes/"+created.ID+"/rotate-secret", nil)
	rotReq.AddCookie(cookie)
	rotReq.Header.Set("X-CSRF-Token", csrf)
	rotRec := httptest.NewRecorder()
	h.ServeHTTP(rotRec, rotReq)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on rotate-secret, got %d: %s", rotRec.Code, rotRec.Body.String())
	}
	var rotated struct {
		AgentSecret string `json:"agent_secret"`
	}
	_ = json.Unmarshal(rotRec.Body.Bytes(), &rotated)
	if rotated.AgentSecret == "" || rotated.AgentSecret == created.AgentSecret {
		t.Fatalf("expected distinct rotated secret")
	}

	now := time.Now().Unix()
	body := []byte(`{"v":1,"type":"hello","ts":` + strconv.FormatInt(now, 10) + `}`)
	nonce := "abcdef0123456789abcdef0123456789"
	canonical := protocol.CanonicalString(http.MethodPost, "/agent/report", created.ID, now, nonce, body)

	// Old secret must be rejected immediately
	oldReq := httptest.NewRequest(http.MethodPost, "/agent/report", bytes.NewReader(body))
	oldReq.Header.Set(protocol.HeaderNodeID, created.ID)
	oldReq.Header.Set(protocol.HeaderTimestamp, strconv.FormatInt(now, 10))
	oldReq.Header.Set(protocol.HeaderNonce, nonce)
	oldReq.Header.Set(protocol.HeaderSignature, protocol.Sign([]byte(created.AgentSecret), canonical))
	oldRec := httptest.NewRecorder()
	h.ServeHTTP(oldRec, oldReq)
	if oldRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with old secret after rotation, got %d", oldRec.Code)
	}

	// New secret must succeed
	newReq := httptest.NewRequest(http.MethodPost, "/agent/report", bytes.NewReader(body))
	newReq.Header.Set(protocol.HeaderNodeID, created.ID)
	newReq.Header.Set(protocol.HeaderTimestamp, strconv.FormatInt(now, 10))
	newReq.Header.Set(protocol.HeaderNonce, nonce)
	newReq.Header.Set(protocol.HeaderSignature, protocol.Sign([]byte(rotated.AgentSecret), canonical))
	newRec := httptest.NewRecorder()
	h.ServeHTTP(newRec, newReq)
	if newRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with rotated secret, got %d: %s", newRec.Code, newRec.Body.String())
	}
}
