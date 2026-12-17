package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func adminJSON(t *testing.T, h http.Handler, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func createTestNode(t *testing.T, h http.Handler, cookie *http.Cookie, csrf, body string) (string, string) {
	t.Helper()
	rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/nodes", body, cookie, csrf)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		ID          string `json:"id"`
		AgentSecret string `json:"agent_secret"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode node: %v", err)
	}
	if out.ID == "" || out.AgentSecret == "" {
		t.Fatalf("create node response missing fields: %s", rec.Body.String())
	}
	return out.ID, out.AgentSecret
}

func TestAuthMeLogoutAndCSRF(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)

	// /me without session
	if rec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/auth/me", "", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated me, got %d", rec.Code)
	}

	cookie, csrf := loginTestAdmin(t, h)

	// /me with session returns csrf token
	meRec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/auth/me", "", cookie, "")
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on me, got %d: %s", meRec.Code, meRec.Body.String())
	}
	var me struct {
		Authenticated bool   `json:"authenticated"`
		SubjectType   string `json:"subject_type"`
		CSRFToken     string `json:"csrf_token"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if !me.Authenticated || me.SubjectType != "admin" || me.CSRFToken != csrf {
		t.Fatalf("unexpected me response: %+v", me)
	}

	// logout requires CSRF
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/auth/logout", "", cookie, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on logout, got %d", rec.Code)
	}
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/auth/logout", "", cookie, "wrong-token"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong CSRF on logout, got %d", rec.Code)
	}

	// cross-origin mutation is rejected even with a valid CSRF token
	crossReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/logout", nil)
	crossReq.AddCookie(cookie)
	crossReq.Header.Set("X-CSRF-Token", csrf)
	crossReq.Header.Set("Origin", "https://evil.example")
	crossRec := httptest.NewRecorder()
	h.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin logout, got %d", crossRec.Code)
	}

	logoutRec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/auth/logout", "", cookie, csrf)
	if logoutRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on logout, got %d: %s", logoutRec.Code, logoutRec.Body.String())
	}
	var cleared *http.Cookie
	for _, ck := range logoutRec.Result().Cookies() {
		if ck.Name == sessionCookieName {
			cleared = ck
		}
	}
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("expected session cookie to be cleared, got %+v", cleared)
	}

	// session is invalid after logout
	if rec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/auth/me", "", cookie, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", rec.Code)
	}
}

func TestAPIKeyListValidationAndRevocation(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)

	// CSRF required on create
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/api-keys", `{"name":"ci"}`, cookie, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", rec.Code)
	}
	// empty and overly long names rejected
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/api-keys", `{"name":"   "}`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty key name, got %d", rec.Code)
	}
	longName := strings.Repeat("k", 81)
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/api-keys", `{"name":"`+longName+`"}`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for long key name, got %d", rec.Code)
	}

	createRec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/api-keys", `{"name":"ci-read"}`, cookie, csrf)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create key: %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Key struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Prefix string `json:"prefix"`
		} `json:"key"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, "pv_ro_") || created.Key.ID == "" {
		t.Fatalf("unexpected create key response: %s", createRec.Body.String())
	}

	// list returns metadata but never the plaintext token
	listRec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/api-keys", "", cookie, "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("list keys: %d %s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), created.Token) {
		t.Fatalf("plaintext token leaked in list response: %s", listRec.Body.String())
	}
	if !strings.Contains(listRec.Body.String(), created.Key.ID) {
		t.Fatalf("expected key id in list response: %s", listRec.Body.String())
	}

	// auth errors on read-only API
	if rec := adminJSON(t, h, http.MethodGet, "/api/v1/ro/nodes", "", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rec.Code)
	}
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/ro/nodes", nil)
	badReq.Header.Set("Authorization", "Bearer pv_ro_invalid")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid bearer token, got %d", badRec.Code)
	}
	wrongScheme := httptest.NewRequest(http.MethodGet, "/api/v1/ro/nodes", nil)
	wrongScheme.Header.Set("Authorization", "Basic "+created.Token)
	wrongSchemeRec := httptest.NewRecorder()
	h.ServeHTTP(wrongSchemeRec, wrongScheme)
	if wrongSchemeRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-bearer scheme, got %d", wrongSchemeRec.Code)
	}

	// deleting unknown key -> 404
	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/api-keys/missing", "", cookie, csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting unknown key, got %d", rec.Code)
	}
	// revoke key -> 204, token no longer accepted
	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/api-keys/"+created.Key.ID, "", cookie, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke key: %d %s", rec.Code, rec.Body.String())
	}
	revokedReq := httptest.NewRequest(http.MethodGet, "/api/v1/ro/nodes", nil)
	revokedReq.Header.Set("Authorization", "Bearer "+created.Token)
	revokedRec := httptest.NewRecorder()
	h.ServeHTTP(revokedRec, revokedReq)
	if revokedRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked key, got %d", revokedRec.Code)
	}
}

func TestNodePatchRotateDelete(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)
	nodeID, oldSecret := createTestNode(t, h, cookie, csrf, `{"name":"box-1"}`)

	// PATCH updates fields
	patchRec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/nodes/"+nodeID,
		`{"name":" box-renamed ","report_interval_sec":60,"billing_reset_day":15,"billing_mode":"unidirectional","traffic_quota_bytes":1073741824,"public_enabled":true,"public_alias":"box-pub","public_region":"Tokyo"}`,
		cookie, csrf)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch node: %d %s", patchRec.Code, patchRec.Body.String())
	}
	listRec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/nodes", "", cookie, "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"box-renamed"`) {
		t.Fatalf("patched name missing from list: %d %s", listRec.Code, listRec.Body.String())
	}

	// validation failures
	badPatches := []struct {
		name string
		body string
		code int
	}{
		{"empty name", `{"name":"  "}`, http.StatusBadRequest},
		{"interval too low", `{"report_interval_sec":4}`, http.StatusBadRequest},
		{"reset day too low", `{"billing_reset_day":0}`, http.StatusBadRequest},
		{"reset day too high", `{"billing_reset_day":29}`, http.StatusBadRequest},
		{"malformed json", `{`, http.StatusBadRequest},
	}
	for _, tc := range badPatches {
		t.Run(tc.name, func(t *testing.T) {
			rec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/nodes/"+nodeID, tc.body, cookie, csrf)
			if rec.Code != tc.code {
				t.Fatalf("expected %d, got %d: %s", tc.code, rec.Code, rec.Body.String())
			}
		})
	}
	if rec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/nodes/node_missing", `{"name":"x"}`, cookie, csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 patching unknown node, got %d", rec.Code)
	}
	// CSRF and origin enforcement on PATCH
	if rec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/nodes/"+nodeID, `{"name":"x"}`, cookie, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on patch, got %d", rec.Code)
	}
	crossReq := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/nodes/"+nodeID, strings.NewReader(`{"name":"x"}`))
	crossReq.AddCookie(cookie)
	crossReq.Header.Set("X-CSRF-Token", csrf)
	crossReq.Header.Set("Origin", "https://evil.example")
	crossRec := httptest.NewRecorder()
	h.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin patch, got %d", crossRec.Code)
	}

	// secret rotation returns a new secret
	rotateRec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/nodes/"+nodeID+"/rotate-secret", "", cookie, csrf)
	if rotateRec.Code != http.StatusOK {
		t.Fatalf("rotate secret: %d %s", rotateRec.Code, rotateRec.Body.String())
	}
	var rotated struct {
		ID          string `json:"id"`
		AgentSecret string `json:"agent_secret"`
	}
	if err := json.Unmarshal(rotateRec.Body.Bytes(), &rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.ID != nodeID || rotated.AgentSecret == "" || rotated.AgentSecret == oldSecret {
		t.Fatalf("expected a fresh agent secret, got %+v", rotated)
	}
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/nodes/node_missing/rotate-secret", "", cookie, csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 rotating unknown node, got %d", rec.Code)
	}

	// delete -> 204, second delete -> 404
	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/nodes/"+nodeID, "", cookie, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("delete node: %d %s", rec.Code, rec.Body.String())
	}
	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/nodes/"+nodeID, "", cookie, csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already-deleted node, got %d", rec.Code)
	}
}

func TestProbesLifecycle(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)
	nodeID, _ := createTestNode(t, h, cookie, csrf, `{"name":"probe-box"}`)

	createRec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/probes",
		`{"node_id":"`+nodeID+`","name":"TCP 443","kind":"tcp","target":"1.1.1.1:443","interval_sec":30,"timeout_ms":4000}`, cookie, csrf)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create probe: %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		IntervalSec int    `json:"interval_sec"`
		TimeoutMS   int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// invalid creates
	invalidCreates := []struct {
		name string
		body string
		code int
	}{
		{"missing fields", `{"node_id":"` + nodeID + `"}`, http.StatusBadRequest},
		{"bad kind", `{"node_id":"` + nodeID + `","name":"x","kind":"udp","target":"1.1.1.1"}`, http.StatusBadRequest},
		{"interval too low", `{"node_id":"` + nodeID + `","name":"x","kind":"tcp","target":"1.1.1.1:80","interval_sec":5}`, http.StatusBadRequest},
		{"unknown node", `{"node_id":"node_missing","name":"x","kind":"tcp","target":"1.1.1.1:80"}`, http.StatusNotFound},
	}
	for _, tc := range invalidCreates {
		t.Run(tc.name, func(t *testing.T) {
			rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/probes", tc.body, cookie, csrf)
			if rec.Code != tc.code {
				t.Fatalf("expected %d, got %d: %s", tc.code, rec.Code, rec.Body.String())
			}
		})
	}

	// list filtered by node
	listRec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/probes?node_id="+nodeID, "", cookie, "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), created.ID) {
		t.Fatalf("list probes: %d %s", listRec.Code, listRec.Body.String())
	}
	if rec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/probes?node_id=node_missing", "", cookie, ""); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), created.ID) {
		t.Fatalf("expected empty probe list for unknown node: %d %s", rec.Code, rec.Body.String())
	}

	// patch probe
	patchRec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/probes/"+created.ID,
		`{"name":"HTTPS main","kind":"https","target":"https://example.com","interval_sec":60,"timeout_ms":8000}`, cookie, csrf)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch probe: %d %s", patchRec.Code, patchRec.Body.String())
	}
	var patched struct {
		Name        string `json:"name"`
		Kind        string `json:"kind"`
		Target      string `json:"target"`
		IntervalSec int    `json:"interval_sec"`
		TimeoutMS   int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(patchRec.Body.Bytes(), &patched); err != nil {
		t.Fatal(err)
	}
	if patched.Name != "HTTPS main" || patched.Kind != "https" || patched.Target != "https://example.com" || patched.IntervalSec != 60 || patched.TimeoutMS != 8000 {
		t.Fatalf("unexpected patched probe: %+v", patched)
	}

	badPatches := []struct {
		name string
		path string
		body string
		code int
	}{
		{"empty name", "/api/v1/admin/probes/" + created.ID, `{"name":" "}`, http.StatusBadRequest},
		{"bad kind", "/api/v1/admin/probes/" + created.ID, `{"kind":"dns"}`, http.StatusBadRequest},
		{"empty target", "/api/v1/admin/probes/" + created.ID, `{"target":" "}`, http.StatusBadRequest},
		{"interval too low", "/api/v1/admin/probes/" + created.ID, `{"interval_sec":10}`, http.StatusBadRequest},
		{"unknown probe", "/api/v1/admin/probes/prb_missing", `{"name":"x"}`, http.StatusNotFound},
	}
	for _, tc := range badPatches {
		t.Run(tc.name, func(t *testing.T) {
			rec := adminJSON(t, h, http.MethodPatch, tc.path, tc.body, cookie, csrf)
			if rec.Code != tc.code {
				t.Fatalf("expected %d, got %d: %s", tc.code, rec.Code, rec.Body.String())
			}
		})
	}

	// results endpoint (empty)
	resRec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/probes/"+created.ID+"/results", "", cookie, "")
	if resRec.Code != http.StatusOK || !strings.Contains(resRec.Body.String(), `"results":[]`) {
		t.Fatalf("probe results: %d %s", resRec.Code, resRec.Body.String())
	}
	if rec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/probes/prb_missing/results", "", cookie, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown probe results, got %d", rec.Code)
	}

	// delete probe
	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/probes/"+created.ID, "", cookie, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("delete probe: %d %s", rec.Code, rec.Body.String())
	}
	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/probes/"+created.ID, "", cookie, csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting deleted probe, got %d", rec.Code)
	}
}

func TestAlertChannelsAndRulesLifecycle(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)

	// invalid channel create
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/alerts/channels", `{"name":"x","kind":"email","config":{}}`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported channel kind, got %d", rec.Code)
	}
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/alerts/channels", `{"name":"x","kind":"webhook","config":{"url":"ftp://bad"}}`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid webhook url, got %d", rec.Code)
	}

	createRec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/alerts/channels",
		`{"name":"Ops","kind":"webhook","config":{"url":"https://hooks.example.com/secret-path","secret":"hmac-key","headers":{"X-Token":"abc"}}}`, cookie, csrf)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create channel: %d %s", createRec.Code, createRec.Body.String())
	}
	var ch struct {
		ID     string         `json:"id"`
		Name   string         `json:"name"`
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &ch); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(createRec.Body.String(), "secret-path") || strings.Contains(createRec.Body.String(), "hmac-key") {
		t.Fatalf("channel create response leaked credentials: %s", createRec.Body.String())
	}

	// PATCH with masked values preserves secrets and updates metadata
	patchRec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/alerts/channels/"+ch.ID,
		`{"name":"Ops Renamed","enabled":false,"config":{"url":"https://hooks.example.com/***","secret":"***"}}`, cookie, csrf)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch channel: %d %s", patchRec.Code, patchRec.Body.String())
	}
	var patched struct {
		Name    string         `json:"name"`
		Enabled bool           `json:"enabled"`
		Config  map[string]any `json:"config"`
	}
	if err := json.Unmarshal(patchRec.Body.Bytes(), &patched); err != nil {
		t.Fatal(err)
	}
	if patched.Name != "Ops Renamed" || patched.Enabled {
		t.Fatalf("unexpected patched channel metadata: %+v", patched)
	}
	if patched.Config["has_secret"] != true {
		t.Fatalf("masked PATCH should preserve secret, got %v", patched.Config)
	}
	if strings.Contains(patchRec.Body.String(), "hmac-key") || strings.Contains(patchRec.Body.String(), "secret-path") {
		t.Fatalf("channel patch response leaked credentials: %s", patchRec.Body.String())
	}

	// invalid patches
	if rec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/alerts/channels/"+ch.ID, `{"name":"  "}`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty channel name, got %d", rec.Code)
	}
	if rec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/alerts/channels/"+ch.ID, `{"config":{"url":"ftp://bad"}}`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid patched url, got %d", rec.Code)
	}
	if rec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/alerts/channels/ch_missing", `{"name":"x"}`, cookie, csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown channel, got %d", rec.Code)
	}

	// delete channel
	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/alerts/channels/"+ch.ID, "", cookie, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("delete channel: %d %s", rec.Code, rec.Body.String())
	}
	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/alerts/channels/"+ch.ID, "", cookie, csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting deleted channel, got %d", rec.Code)
	}

	// alert rules lifecycle
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/alerts/rules", `{"metric":"unknown"}`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported metric, got %d", rec.Code)
	}
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/alerts/rules", `{"metric":"cpu","node_id":"node_missing"}`, cookie, csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown node in rule, got %d", rec.Code)
	}
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/alerts/rules", `{"metric":"cpu","duration_sec":-1}`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative duration, got %d", rec.Code)
	}
	if rec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/alerts/rules", `{"metric":"cpu","cooldown_sec":-1}`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative cooldown, got %d", rec.Code)
	}

	ruleRec := adminJSON(t, h, http.MethodPost, "/api/v1/admin/alerts/rules", `{"metric":"cpu","threshold":90,"duration_sec":60,"cooldown_sec":300}`, cookie, csrf)
	if ruleRec.Code != http.StatusCreated {
		t.Fatalf("create rule: %d %s", ruleRec.Code, ruleRec.Body.String())
	}
	var rule struct {
		ID          string  `json:"id"`
		Metric      string  `json:"metric"`
		Threshold   float64 `json:"threshold"`
		DurationSec int     `json:"duration_sec"`
		CooldownSec int     `json:"cooldown_sec"`
	}
	if err := json.Unmarshal(ruleRec.Body.Bytes(), &rule); err != nil {
		t.Fatal(err)
	}
	if rule.ID == "" || rule.Metric != "cpu" || rule.DurationSec != 60 || rule.CooldownSec != 300 {
		t.Fatalf("unexpected created rule: %+v", rule)
	}

	listRec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/alerts/rules", "", cookie, "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), rule.ID) {
		t.Fatalf("list rules: %d %s", listRec.Code, listRec.Body.String())
	}

	rulePatch := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/alerts/rules/"+rule.ID,
		`{"metric":"mem","threshold":85,"duration_sec":0,"cooldown_sec":120,"enabled":false}`, cookie, csrf)
	if rulePatch.Code != http.StatusOK {
		t.Fatalf("patch rule: %d %s", rulePatch.Code, rulePatch.Body.String())
	}
	var patchedRule struct {
		Metric      string  `json:"metric"`
		Threshold   float64 `json:"threshold"`
		DurationSec int     `json:"duration_sec"`
		CooldownSec int     `json:"cooldown_sec"`
		Enabled     bool    `json:"enabled"`
	}
	if err := json.Unmarshal(rulePatch.Body.Bytes(), &patchedRule); err != nil {
		t.Fatal(err)
	}
	if patchedRule.Metric != "mem" || patchedRule.Threshold != 85 || patchedRule.DurationSec != 0 || patchedRule.CooldownSec != 120 || patchedRule.Enabled {
		t.Fatalf("unexpected patched rule: %+v", patchedRule)
	}

	badRulePatches := []struct {
		name string
		path string
		body string
		code int
	}{
		{"bad metric", "/api/v1/admin/alerts/rules/" + rule.ID, `{"metric":"nope"}`, http.StatusBadRequest},
		{"negative duration", "/api/v1/admin/alerts/rules/" + rule.ID, `{"duration_sec":-5}`, http.StatusBadRequest},
		{"negative cooldown", "/api/v1/admin/alerts/rules/" + rule.ID, `{"cooldown_sec":-5}`, http.StatusBadRequest},
		{"unknown node", "/api/v1/admin/alerts/rules/" + rule.ID, `{"node_id":"node_missing"}`, http.StatusNotFound},
		{"unknown rule", "/api/v1/admin/alerts/rules/rule_missing", `{"threshold":1}`, http.StatusNotFound},
	}
	for _, tc := range badRulePatches {
		t.Run(tc.name, func(t *testing.T) {
			rec := adminJSON(t, h, http.MethodPatch, tc.path, tc.body, cookie, csrf)
			if rec.Code != tc.code {
				t.Fatalf("expected %d, got %d: %s", tc.code, rec.Code, rec.Body.String())
			}
		})
	}

	// clearing node_id via empty string is allowed
	clearRec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/alerts/rules/"+rule.ID, `{"node_id":""}`, cookie, csrf)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("clear node_id: %d %s", clearRec.Code, clearRec.Body.String())
	}

	eventsRec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/alerts/events?limit=10", "", cookie, "")
	if eventsRec.Code != http.StatusOK || !strings.Contains(eventsRec.Body.String(), `"events":[]`) {
		t.Fatalf("list events: %d %s", eventsRec.Code, eventsRec.Body.String())
	}

	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/alerts/rules/"+rule.ID, "", cookie, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("delete rule: %d %s", rec.Code, rec.Body.String())
	}
	if rec := adminJSON(t, h, http.MethodDelete, "/api/v1/admin/alerts/rules/"+rule.ID, "", cookie, csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting deleted rule, got %d", rec.Code)
	}
}

func TestPublicConfigGetPatchAndStatusProjection(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)

	getRec := adminJSON(t, h, http.MethodGet, "/api/v1/admin/public-config", "", cookie, "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("get public config: %d %s", getRec.Code, getRec.Body.String())
	}

	// disabled by default
	if rec := adminJSON(t, h, http.MethodGet, "/api/v1/public/status", "", nil, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 while public page disabled, got %d", rec.Code)
	}

	patchRec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/public-config",
		`{"enabled":true,"site_title":"  My Status  ","announcement":"  All good  ","theme":"dark"}`, cookie, csrf)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch public config: %d %s", patchRec.Code, patchRec.Body.String())
	}
	var cfg struct {
		Enabled      bool   `json:"enabled"`
		SiteTitle    string `json:"site_title"`
		Announcement string `json:"announcement"`
		Theme        string `json:"theme"`
	}
	if err := json.Unmarshal(patchRec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled || cfg.SiteTitle != "My Status" || cfg.Announcement != "All good" || cfg.Theme != "dark" {
		t.Fatalf("unexpected public config: %+v", cfg)
	}

	nodeID, _ := createTestNode(t, h, cookie, csrf, `{"name":"secret-hostname","public_enabled":true,"public_alias":"edge-1","public_region":"EU"}`)

	statusRec := adminJSON(t, h, http.MethodGet, "/api/v1/public/status", "", nil, "")
	if statusRec.Code != http.StatusOK {
		t.Fatalf("public status: %d %s", statusRec.Code, statusRec.Body.String())
	}
	body := statusRec.Body.String()
	if !strings.Contains(body, `"edge-1"`) || !strings.Contains(body, `"My Status"`) {
		t.Fatalf("expected alias and site title in public status: %s", body)
	}
	for _, secret := range []string{nodeID, "secret-hostname"} {
		if strings.Contains(body, secret) {
			t.Fatalf("private field %q leaked in public status: %s", secret, body)
		}
	}

	// invalid JSON rejected
	if rec := adminJSON(t, h, http.MethodPatch, "/api/v1/admin/public-config", `{`, cookie, csrf); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed public config, got %d", rec.Code)
	}
}
