package alert

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/server/crypto"
	"github.com/yourwayai/Pit-Viper/internal/server/storage"
)

func TestAlertEngineDebounceCooldownRecoveryAndChannels(t *testing.T) {
	ctx := context.Background()
	s, err := storage.Open(ctx, filepath.Join(t.TempDir(), "alert-engine.db"), storage.Options{
		BatchSize:     1,
		FlushInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer func() { _ = s.Close() }()

	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewCipherFromHex: %v", err)
	}

	var mu sync.Mutex
	var webhookEvents []NotificationPayload
	var webhookSigs []string
	var telegramTexts []string

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p NotificationPayload
		_ = json.Unmarshal(body, &p)
		mu.Lock()
		webhookEvents = append(webhookEvents, p)
		webhookSigs = append(webhookSigs, r.Header.Get("X-PitViper-Signature"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		if txt, ok := req["text"].(string); ok {
			telegramTexts = append(telegramTexts, txt)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	// Register encrypted webhook + telegram channels
	whCfg, _ := json.Marshal(WebhookConfig{URL: webhookSrv.URL + "/secret-hook", Secret: "top-secret"})
	whEnc, _ := cipher.Seal(whCfg, []byte("alert_channel:ch_wh"))
	_ = s.UpsertAlertChannel(ctx, storage.AlertChannelRecord{
		ID: "ch_wh", Name: "Webhook", Kind: ChannelWebhook, ConfigEnc: whEnc, Enabled: true, CreatedTS: 1,
	})

	tgCfg, _ := json.Marshal(TelegramConfig{BotToken: "123456:ABCDEF", ChatID: "-100999", APIBase: tgSrv.URL})
	tgEnc, _ := cipher.Seal(tgCfg, []byte("alert_channel:ch_tg"))
	_ = s.UpsertAlertChannel(ctx, storage.AlertChannelRecord{
		ID: "ch_tg", Name: "Telegram", Kind: ChannelTelegram, ConfigEnc: tgEnc, Enabled: true, CreatedTS: 2,
	})

	// Register node + CPU rule (threshold 80%, duration 30s, cooldown 300s) + TLS expiry rule
	_ = s.UpsertNode(ctx, storage.NodeRecord{
		ID: "n1", Name: "prod-1", AgentSecretEnc: []byte("sec"),
	})
	_ = s.UpsertAlertRule(ctx, storage.AlertRuleRecord{
		ID: "r_cpu", Metric: MetricCPU, Threshold: 80, DurationSec: 30, CooldownSec: 300, Enabled: true,
	})
	_ = s.UpsertAlertRule(ctx, storage.AlertRuleRecord{
		ID: "r_tls", Metric: MetricTLSExpireDays, Threshold: 14, DurationSec: 0, CooldownSec: 300, Enabled: true,
	})

	p, err := s.CreateProbe(ctx, storage.ProbeRecord{
		ID: "prb_tls", NodeID: "n1", Name: "Web TLS", Kind: "https", Target: "https://example.com", IntervalSec: 30,
	})
	if err != nil {
		t.Fatalf("CreateProbe: %v", err)
	}

	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	_ = s.SubmitMetric(ctx, storage.MetricPoint{
		NodeID: "n1", TS: t0.Unix(), CPUAvgPct: 92, CPUMaxPct: 95, MemAvgPct: 40, MemMaxPct: 40, DiskAvgPct: 20, DiskMaxPct: 20,
	})
	daysLeft := 7
	_ = s.RecordProbeResults(ctx, "n1", []storage.ProbeResultRecord{
		{ProbeID: p.ID, TS: t0.Unix(), OK: true, LatencyMS: 12, TLSExpireDays: &daysLeft},
	})

	engine := NewEngine(s, cipher, NewDispatcher())

	// Tick 1 (t0): CPU enters pending (duration 30s), TLS fires immediately (duration 0s)
	if err := engine.EvaluateOnce(ctx, t0); err != nil {
		t.Fatalf("EvaluateOnce t0: %v", err)
	}
	mu.Lock()
	if len(webhookEvents) != 1 || webhookEvents[0].Metric != MetricTLSExpireDays || webhookEvents[0].Event != "firing" {
		t.Fatalf("expected only TLS firing at t0, got %+v", webhookEvents)
	}
	mu.Unlock()

	// Verify HMAC signature on webhook
	expectedBody, _ := json.Marshal(webhookEvents[0])
	mac := hmac.New(sha256.New, []byte("top-secret"))
	mac.Write(expectedBody)
	if webhookSigs[0] != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("unexpected webhook HMAC signature: %q", webhookSigs[0])
	}

	// Tick 2 (t0 + 15s): CPU still pending (debounce holds)
	if err := engine.EvaluateOnce(ctx, t0.Add(15*time.Second)); err != nil {
		t.Fatalf("EvaluateOnce t0+15s: %v", err)
	}
	mu.Lock()
	if len(webhookEvents) != 1 {
		t.Fatalf("expected CPU still pending at +15s, got %d events", len(webhookEvents))
	}
	mu.Unlock()

	// Tick 3 (t0 + 35s): CPU exceeds 30s duration -> fires!
	if err := engine.EvaluateOnce(ctx, t0.Add(35*time.Second)); err != nil {
		t.Fatalf("EvaluateOnce t0+35s: %v", err)
	}
	mu.Lock()
	if len(webhookEvents) != 2 || webhookEvents[1].Metric != MetricCPU || webhookEvents[1].Event != "firing" {
		t.Fatalf("expected CPU firing at +35s, got %+v", webhookEvents)
	}
	if len(telegramTexts) != 2 {
		t.Fatalf("expected 2 telegram notifications, got %d", len(telegramTexts))
	}
	mu.Unlock()

	// Tick 4 (t0 + 60s): CPU recovers to 30% -> resolved notification sent!
	_ = s.SubmitMetric(ctx, storage.MetricPoint{
		NodeID: "n1", TS: t0.Add(60 * time.Second).Unix(), CPUAvgPct: 30, CPUMaxPct: 35, MemAvgPct: 40, MemMaxPct: 40, DiskAvgPct: 20, DiskMaxPct: 20,
	})
	if err := engine.EvaluateOnce(ctx, t0.Add(60*time.Second)); err != nil {
		t.Fatalf("EvaluateOnce t0+60s: %v", err)
	}
	mu.Lock()
	if len(webhookEvents) != 3 || webhookEvents[2].Metric != MetricCPU || webhookEvents[2].Event != "resolved" {
		t.Fatalf("expected CPU resolved at +60s, got %+v", webhookEvents)
	}
	mu.Unlock()

	// Tick 5 (t0 + 120s): CPU spikes again within 300s cooldown -> DB records firing, but notification suppressed by cooldown!
	_ = s.SubmitMetric(ctx, storage.MetricPoint{
		NodeID: "n1", TS: t0.Add(120 * time.Second).Unix(), CPUAvgPct: 95, CPUMaxPct: 95, MemAvgPct: 40, MemMaxPct: 40, DiskAvgPct: 20, DiskMaxPct: 20,
	})
	_ = engine.EvaluateOnce(ctx, t0.Add(120*time.Second))
	_ = engine.EvaluateOnce(ctx, t0.Add(155*time.Second))

	mu.Lock()
	if len(webhookEvents) != 3 {
		t.Fatalf("expected cooldown to suppress notification within 300s, got %d webhook events", len(webhookEvents))
	}
	mu.Unlock()

	// MaskChannelConfig must never expose secrets or path tokens
	maskedWH := MaskChannelConfig(ChannelWebhook, whCfg)
	if maskedWH["url"] != webhookSrv.URL+"/***" || maskedWH["has_secret"] != true {
		t.Fatalf("unexpected masked webhook config: %+v", maskedWH)
	}
	maskedTG := MaskChannelConfig(ChannelTelegram, tgCfg)
	if maskedTG["bot_token"] == "123456:ABCDEF" || maskedTG["chat_id"] != "-100999" {
		t.Fatalf("unexpected masked telegram config: %+v", maskedTG)
	}
}
