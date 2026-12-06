package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
	_ "modernc.org/sqlite"
)

func TestSystemBackupHotDownloadAndIntegrity(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)

	// Without CSRF -> 403
	noCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/admin/system/backup", nil)
	noCSRF.AddCookie(cookie)
	noCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(noCSRFRec, noCSRF)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", noCSRFRec.Code)
	}

	// Create a node so DB is non-empty
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(`{"name":"backup-check"}`))
	createReq.AddCookie(cookie)
	createReq.Header.Set("X-CSRF-Token", csrf)
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create node failed: %d", createRec.Code)
	}

	// Download hot backup
	bkReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/system/backup", nil)
	bkReq.AddCookie(cookie)
	bkReq.Header.Set("X-CSRF-Token", csrf)
	bkRec := httptest.NewRecorder()
	h.ServeHTTP(bkRec, bkReq)
	if bkRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on backup, got %d: %s", bkRec.Code, bkRec.Body.String())
	}
	if ct := bkRec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cd := bkRec.Header().Get("Content-Disposition"); !strings.Contains(cd, "pit-viper-backup-") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}
	raw := bkRec.Body.Bytes()
	if len(raw) < 1024 || !strings.HasPrefix(string(raw), "SQLite format 3\x00") {
		t.Fatalf("invalid sqlite backup header/size: len=%d", len(raw))
	}

	tmpPath := filepath.Join(t.TempDir(), "downloaded.db")
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		t.Fatalf("write temp db: %v", err)
	}
	db, err := sql.Open("sqlite", tmpPath)
	if err != nil {
		t.Fatalf("open downloaded db: %v", err)
	}
	defer func() { _ = db.Close() }()
	var integrity string
	if err := db.QueryRowContext(context.Background(), `PRAGMA integrity_check;`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("backup integrity check failed: %q (err=%v)", integrity, err)
	}
}

func TestProbesSyncIngestAndPublicSanitization(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)

	// Enable public status page
	pubPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/public-config", strings.NewReader(`{"enabled":true,"site_title":"Probe Status"}`))
	pubPatch.AddCookie(cookie)
	pubPatch.Header.Set("X-CSRF-Token", csrf)
	h.ServeHTTP(httptest.NewRecorder(), pubPatch)

	// Create public node
	createNode := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(`{"name":"edge-node","public_enabled":true,"public_alias":"edge-pub"}`))
	createNode.AddCookie(cookie)
	createNode.Header.Set("X-CSRF-Token", csrf)
	nodeRec := httptest.NewRecorder()
	h.ServeHTTP(nodeRec, createNode)
	var created struct {
		ID          string `json:"id"`
		AgentSecret string `json:"agent_secret"`
	}
	_ = json.Unmarshal(nodeRec.Body.Bytes(), &created)

	// Interval < 15s rejected with 400
	badProbe := httptest.NewRequest(http.MethodPost, "/api/v1/admin/probes", strings.NewReader(`{"node_id":"`+created.ID+`","name":"Bad","kind":"tcp","target":"1.1.1.1:443","interval_sec":5}`))
	badProbe.AddCookie(cookie)
	badProbe.Header.Set("X-CSRF-Token", csrf)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badProbe)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for interval < 15s, got %d", badRec.Code)
	}

	// Create valid HTTPS probe
	goodProbe := httptest.NewRequest(http.MethodPost, "/api/v1/admin/probes", strings.NewReader(`{"node_id":"`+created.ID+`","name":"Main HTTPS","kind":"https","target":"https://internal.secret.local:8443/health","interval_sec":30,"timeout_ms":4000}`))
	goodProbe.AddCookie(cookie)
	goodProbe.Header.Set("X-CSRF-Token", csrf)
	goodRec := httptest.NewRecorder()
	h.ServeHTTP(goodRec, goodProbe)
	if goodRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create probe, got %d: %s", goodRec.Code, goodRec.Body.String())
	}
	var prb struct {
		ID       string `json:"id"`
		Revision int64  `json:"revision"`
	}
	_ = json.Unmarshal(goodRec.Body.Bytes(), &prb)

	// Agent sends metric_report with probe_revision=0 -> receives update_probes command!
	now := time.Now().Unix()
	mPayload, _ := json.Marshal(protocol.MetricReportPayload{TS: now, ProbeRevision: 0, CPUAvgPct: 10})
	mEnv, _ := json.Marshal(protocol.Envelope{Version: 1, Type: protocol.MsgMetricReport, TS: now, Payload: mPayload})
	mRec := sendSignedAgentReport(t, h, created.ID, created.AgentSecret, now, "11111111111111111111111111111111", mEnv)
	if mRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on metric_report, got %d: %s", mRec.Code, mRec.Body.String())
	}
	var fb protocol.FallbackReportResponse
	_ = json.Unmarshal(mRec.Body.Bytes(), &fb)
	if len(fb.Commands) != 1 || fb.Commands[0].Type != protocol.CmdUpdateProbes {
		t.Fatalf("expected update_probes downlink command, got %+v", fb.Commands)
	}

	// Agent sends probe_result
	days := 18
	pPayload, _ := json.Marshal(protocol.ProbeResultBatchPayload{
		Results: []protocol.ProbeResultItem{{ProbeID: prb.ID, TS: now, OK: true, LatencyMS: 14, TLSExpireDays: &days}},
	})
	pEnv, _ := json.Marshal(protocol.Envelope{Version: 1, Type: protocol.MsgProbeResult, TS: now, Payload: pPayload})
	pRec := sendSignedAgentReport(t, h, created.ID, created.AgentSecret, now, "22222222222222222222222222222222", pEnv)
	if pRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on probe_result, got %d: %s", pRec.Code, pRec.Body.String())
	}

	// Public status exposes sanitized probe summary ONLY (no target, no probe_id, no tls_expire_days)
	pubReq := httptest.NewRequest(http.MethodGet, "/api/v1/public/status", nil)
	pubRec := httptest.NewRecorder()
	h.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusOK {
		t.Fatalf("expected 200 public status, got %d", pubRec.Code)
	}
	pubBody := pubRec.Body.String()
	if !strings.Contains(pubBody, `"Main HTTPS"`) || !strings.Contains(pubBody, `"latency_ms":14`) {
		t.Fatalf("expected sanitized probe summary in public status: %s", pubBody)
	}
	for _, secret := range []string{"internal.secret.local", prb.ID, "tls_expire_days"} {
		if strings.Contains(pubBody, secret) {
			t.Fatalf("private probe field %q leaked in public status: %s", secret, pubBody)
		}
	}
}

func TestAlertChannelsMaskingAndTestEndpoint(t *testing.T) {
	h, _, _ := newTestRouterWithStore(t)
	cookie, csrf := loginTestAdmin(t, h)

	var received string
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Get("X-PitViper-Signature")
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// Create webhook channel
	chReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/alerts/channels", strings.NewReader(`{"name":"Ops","kind":"webhook","config":{"url":"`+whSrv.URL+`/hooks/supersecret","secret":"hmac-key"}}`))
	chReq.AddCookie(cookie)
	chReq.Header.Set("X-CSRF-Token", csrf)
	chRec := httptest.NewRecorder()
	h.ServeHTTP(chRec, chReq)
	if chRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating channel, got %d: %s", chRec.Code, chRec.Body.String())
	}
	if strings.Contains(chRec.Body.String(), "supersecret") || strings.Contains(chRec.Body.String(), "hmac-key") {
		t.Fatalf("create channel response leaked secret: %s", chRec.Body.String())
	}
	var ch struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(chRec.Body.Bytes(), &ch)

	// GET channels must also mask credentials
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/alerts/channels", nil)
	listReq.AddCookie(cookie)
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), "supersecret") || strings.Contains(listRec.Body.String(), "hmac-key") {
		t.Fatalf("list channels leaked secret or failed: %d %s", listRec.Code, listRec.Body.String())
	}

	// Test channel triggers webhook delivery
	testReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/alerts/channels/"+ch.ID+"/test", nil)
	testReq.AddCookie(cookie)
	testReq.Header.Set("X-CSRF-Token", csrf)
	testRec := httptest.NewRecorder()
	h.ServeHTTP(testRec, testReq)
	if testRec.Code != http.StatusOK || !strings.HasPrefix(received, "sha256=") {
		t.Fatalf("expected 200 and signed test webhook, got %d (%s), sig=%q", testRec.Code, testRec.Body.String(), received)
	}

	// Create alert rule
	ruleReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/alerts/rules", strings.NewReader(`{"metric":"cpu","threshold":90,"duration_sec":60,"cooldown_sec":300}`))
	ruleReq.AddCookie(cookie)
	ruleReq.Header.Set("X-CSRF-Token", csrf)
	ruleRec := httptest.NewRecorder()
	h.ServeHTTP(ruleRec, ruleReq)
	if ruleRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating rule, got %d: %s", ruleRec.Code, ruleRec.Body.String())
	}
}

func sendSignedAgentReport(t *testing.T, h http.Handler, nodeID, secret string, ts int64, nonce string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	canonical := protocol.CanonicalString(http.MethodPost, "/agent/report", nodeID, ts, nonce, body)
	sig := protocol.Sign([]byte(secret), canonical)
	req := httptest.NewRequest(http.MethodPost, "/agent/report", bytes.NewReader(body))
	req.Header.Set(protocol.HeaderNodeID, nodeID)
	req.Header.Set(protocol.HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(protocol.HeaderNonce, nonce)
	req.Header.Set(protocol.HeaderSignature, sig)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
