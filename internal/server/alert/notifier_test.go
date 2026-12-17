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
	"strings"
	"testing"
)

func TestValidateChannelConfig(t *testing.T) {
	t.Run("webhook valid trims fields", func(t *testing.T) {
		out, err := ValidateChannelConfig(ChannelWebhook, json.RawMessage(`{"url":"  https://hooks.example.com/notify  ","secret":" s3cret "}`))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var cfg WebhookConfig
		if err := json.Unmarshal(out, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.URL != "https://hooks.example.com/notify" || cfg.Secret != "s3cret" {
			t.Fatalf("unexpected normalized config: %+v", cfg)
		}
	})

	cases := []struct {
		name string
		kind string
		raw  string
		want string
	}{
		{"webhook invalid json", ChannelWebhook, `{`, "invalid webhook config"},
		{"webhook missing url", ChannelWebhook, `{}`, "invalid webhook url"},
		{"webhook non-http scheme", ChannelWebhook, `{"url":"ftp://example.com/hook"}`, "scheme must be http or https"},
		{"webhook missing host", ChannelWebhook, `{"url":"https:///hook"}`, "host is required"},
		{"telegram missing token", ChannelTelegram, `{"chat_id":"123"}`, "bot_token and chat_id are required"},
		{"telegram missing chat", ChannelTelegram, `{"bot_token":"abc"}`, "bot_token and chat_id are required"},
		{"telegram bad api_base", ChannelTelegram, `{"bot_token":"abc","chat_id":"1","api_base":"ws://example.com"}`, "invalid telegram api_base"},
		{"unsupported kind", "email", `{}`, "unsupported channel kind"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateChannelConfig(tc.kind, json.RawMessage(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	t.Run("telegram valid normalizes api base", func(t *testing.T) {
		out, err := ValidateChannelConfig(ChannelTelegram, json.RawMessage(`{"bot_token":" 123:abc ","chat_id":" 42 ","api_base":" https://tg.example.com/ "}`))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var cfg TelegramConfig
		if err := json.Unmarshal(out, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.BotToken != "123:abc" || cfg.ChatID != "42" || cfg.APIBase != "https://tg.example.com" {
			t.Fatalf("unexpected normalized config: %+v", cfg)
		}
	})
}

func TestMergeChannelConfigForPatch(t *testing.T) {
	t.Run("webhook preserves masked url and secret", func(t *testing.T) {
		existing := []byte(`{"url":"https://hooks.example.com/secret-path","secret":"topsecret","headers":{"X-Token":"abc"}}`)
		merged, err := MergeChannelConfigForPatch(ChannelWebhook, existing, json.RawMessage(`{"url":"https://hooks.example.com/***","secret":"***"}`))
		if err != nil {
			t.Fatalf("merge failed: %v", err)
		}
		var cfg WebhookConfig
		if err := json.Unmarshal(merged, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.URL != "https://hooks.example.com/secret-path" || cfg.Secret != "topsecret" {
			t.Fatalf("masked fields were not preserved: %+v", cfg)
		}
		if cfg.Headers["X-Token"] != "abc" {
			t.Fatalf("headers were not preserved: %+v", cfg.Headers)
		}
	})

	t.Run("webhook applies explicit new secret", func(t *testing.T) {
		existing := []byte(`{"url":"https://hooks.example.com/a","secret":"old"}`)
		merged, err := MergeChannelConfigForPatch(ChannelWebhook, existing, json.RawMessage(`{"url":"https://hooks.example.com/b","secret":"new"}`))
		if err != nil {
			t.Fatalf("merge failed: %v", err)
		}
		var cfg WebhookConfig
		if err := json.Unmarshal(merged, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.URL != "https://hooks.example.com/b" || cfg.Secret != "new" {
			t.Fatalf("unexpected merged config: %+v", cfg)
		}
	})

	t.Run("telegram preserves masked token and omitted fields", func(t *testing.T) {
		existing := []byte(`{"bot_token":"123456:ABCDEF","chat_id":"-100123","api_base":"https://tg.example.com"}`)
		merged, err := MergeChannelConfigForPatch(ChannelTelegram, existing, json.RawMessage(`{"bot_token":"1234***CDEF"}`))
		if err != nil {
			t.Fatalf("merge failed: %v", err)
		}
		var cfg TelegramConfig
		if err := json.Unmarshal(merged, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.BotToken != "123456:ABCDEF" || cfg.ChatID != "-100123" || cfg.APIBase != "https://tg.example.com" {
			t.Fatalf("unexpected merged config: %+v", cfg)
		}
	})

	t.Run("invalid json and unsupported kind", func(t *testing.T) {
		if _, err := MergeChannelConfigForPatch(ChannelWebhook, []byte(`{}`), json.RawMessage(`{`)); err == nil {
			t.Fatal("expected json error")
		}
		if _, err := MergeChannelConfigForPatch("email", []byte(`{}`), json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "unsupported channel kind") {
			t.Fatalf("expected unsupported kind error, got %v", err)
		}
	})
}

func TestMaskChannelConfig(t *testing.T) {
	webhook := MaskChannelConfig(ChannelWebhook, []byte(`{"url":"https://hooks.example.com/secret-path?token=abc","secret":"topsecret","headers":{"X-Token":"abc"}}`))
	if webhook["url"] != "https://hooks.example.com/***" {
		t.Fatalf("url not masked: %v", webhook["url"])
	}
	if webhook["has_secret"] != true {
		t.Fatalf("expected has_secret true, got %v", webhook["has_secret"])
	}
	if _, leaked := webhook["secret"]; leaked {
		t.Fatal("secret leaked in masked webhook config")
	}
	headers, ok := webhook["headers"].(map[string]string)
	if !ok || headers["X-Token"] != "***" {
		t.Fatalf("headers not masked: %v", webhook["headers"])
	}

	rootOnly := MaskChannelConfig(ChannelWebhook, []byte(`{"url":"https://hooks.example.com/"}`))
	if rootOnly["url"] != "https://hooks.example.com" {
		t.Fatalf("unexpected root url mask: %v", rootOnly["url"])
	}

	tg := MaskChannelConfig(ChannelTelegram, []byte(`{"bot_token":"123456789:ABCDEFGHIJ","chat_id":"42","api_base":"https://tg.example.com"}`))
	masked, _ := tg["bot_token"].(string)
	if masked == "123456789:ABCDEFGHIJ" || !strings.Contains(masked, "***") {
		t.Fatalf("telegram token not masked: %q", masked)
	}
	if tg["chat_id"] != "42" || tg["api_base"] != "https://tg.example.com" {
		t.Fatalf("unexpected telegram masked config: %v", tg)
	}

	short := MaskChannelConfig(ChannelTelegram, []byte(`{"bot_token":"short","chat_id":"1"}`))
	if short["bot_token"] != "***" {
		t.Fatalf("short token should be fully masked, got %v", short["bot_token"])
	}

	if got := MaskChannelConfig("email", []byte(`{}`)); len(got) != 0 {
		t.Fatalf("unsupported kind should return empty map, got %v", got)
	}
}

func TestDispatcherSendWebhook(t *testing.T) {
	var gotSig, gotCustom, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		gotSig = r.Header.Get("X-PitViper-Signature")
		gotCustom = r.Header.Get("X-Custom")
		if r.Header.Get("User-Agent") != "Pit-Viper-Alert/1.0" {
			t.Errorf("unexpected user agent %q", r.Header.Get("User-Agent"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg, err := ValidateChannelConfig(ChannelWebhook, json.RawMessage(`{"url":"`+server.URL+`/hook","secret":"whsec","headers":{"X-Custom":"value"}}`))
	if err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher()
	payload := NotificationPayload{Event: "firing", Metric: MetricCPU, Value: 91, Threshold: 90, Message: "CPU high", TS: 1700000000}
	if err := d.Send(context.Background(), ChannelWebhook, cfg, payload); err != nil {
		t.Fatalf("send webhook: %v", err)
	}
	mac := hmac.New(sha256.New, []byte("whsec"))
	mac.Write([]byte(gotBody))
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("signature mismatch: got %q want %q", gotSig, wantSig)
	}
	if gotCustom != "value" {
		t.Fatalf("custom header not forwarded: %q", gotCustom)
	}
	var decoded NotificationPayload
	if err := json.Unmarshal([]byte(gotBody), &decoded); err != nil || decoded.Metric != MetricCPU || decoded.Message != "CPU high" {
		t.Fatalf("unexpected webhook payload: %s (%v)", gotBody, err)
	}

	failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failServer.Close()
	failCfg, err := ValidateChannelConfig(ChannelWebhook, json.RawMessage(`{"url":"`+failServer.URL+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Send(context.Background(), ChannelWebhook, failCfg, payload); err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("expected non-2xx error, got %v", err)
	}
}

func TestDispatcherSendTelegram(t *testing.T) {
	var gotPath, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg, err := ValidateChannelConfig(ChannelTelegram, json.RawMessage(`{"bot_token":"123:ABC","chat_id":"-100","api_base":"`+server.URL+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher()
	payload := NotificationPayload{Event: "resolved", NodeName: "box1", Message: "CPU recovered", TS: 1700000000}
	if err := d.Send(context.Background(), ChannelTelegram, cfg, payload); err != nil {
		t.Fatalf("send telegram: %v", err)
	}
	if gotPath != "/bot123:ABC/sendMessage" {
		t.Fatalf("unexpected telegram path %q", gotPath)
	}
	var body struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
	}
	if err := json.Unmarshal([]byte(gotBody), &body); err != nil {
		t.Fatal(err)
	}
	if body.ChatID != "-100" || !strings.Contains(body.Text, "RESOLVED") || !strings.Contains(body.Text, "box1") {
		t.Fatalf("unexpected telegram payload: %+v", body)
	}

	failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failServer.Close()
	failCfg, err := ValidateChannelConfig(ChannelTelegram, json.RawMessage(`{"bot_token":"123:ABC","chat_id":"-100","api_base":"`+failServer.URL+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Send(context.Background(), ChannelTelegram, failCfg, payload); err == nil || !strings.Contains(err.Error(), "status 502") {
		t.Fatalf("expected telegram non-2xx error, got %v", err)
	}
}

func TestDispatcherSendUnsupportedKindAndBadConfig(t *testing.T) {
	d := NewDispatcher()
	if err := d.Send(context.Background(), "email", []byte(`{}`), NotificationPayload{}); err == nil || !strings.Contains(err.Error(), "unsupported channel kind") {
		t.Fatalf("expected unsupported kind error, got %v", err)
	}
	if err := d.Send(context.Background(), ChannelWebhook, []byte(`{`), NotificationPayload{}); err == nil {
		t.Fatal("expected bad webhook config error")
	}
	if err := d.Send(context.Background(), ChannelTelegram, []byte(`{`), NotificationPayload{}); err == nil {
		t.Fatal("expected bad telegram config error")
	}
}
