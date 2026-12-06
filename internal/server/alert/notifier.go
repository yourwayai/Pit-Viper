package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultTelegramAPIBase = "https://api.telegram.org"

// WebhookConfig configures an HTTP JSON webhook notification target.
type WebhookConfig struct {
	URL     string            `json:"url"`
	Secret  string            `json:"secret,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// TelegramConfig configures a Telegram Bot API notification target.
type TelegramConfig struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
	APIBase  string `json:"api_base,omitempty"`
}

// NotificationPayload is the structured alert event dispatched to channels.
type NotificationPayload struct {
	Event     string  `json:"event"`
	RuleID    string  `json:"rule_id,omitempty"`
	NodeID    string  `json:"node_id,omitempty"`
	NodeName  string  `json:"node_name,omitempty"`
	Metric    string  `json:"metric,omitempty"`
	Value     float64 `json:"value,omitempty"`
	Threshold float64 `json:"threshold,omitempty"`
	Message   string  `json:"message"`
	TS        int64   `json:"ts"`
}

// Dispatcher sends alert notifications to Webhook and Telegram targets.
type Dispatcher struct {
	client *http.Client
}

// NewDispatcher creates a Dispatcher with a bounded HTTP timeout.
func NewDispatcher() *Dispatcher {
	return &Dispatcher{
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

// ValidateChannelConfig validates and normalizes channel-specific JSON config before encryption.
func ValidateChannelConfig(kind string, raw json.RawMessage) ([]byte, error) {
	switch kind {
	case ChannelWebhook:
		var cfg WebhookConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("invalid webhook config: %w", err)
		}
		cfg.URL = strings.TrimSpace(cfg.URL)
		cfg.Secret = strings.TrimSpace(cfg.Secret)
		if err := validateHTTPURL(cfg.URL); err != nil {
			return nil, fmt.Errorf("invalid webhook url: %w", err)
		}
		return json.Marshal(cfg)
	case ChannelTelegram:
		var cfg TelegramConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("invalid telegram config: %w", err)
		}
		cfg.BotToken = strings.TrimSpace(cfg.BotToken)
		cfg.ChatID = strings.TrimSpace(cfg.ChatID)
		cfg.APIBase = strings.TrimRight(strings.TrimSpace(cfg.APIBase), "/")
		if cfg.BotToken == "" || cfg.ChatID == "" {
			return nil, errors.New("telegram bot_token and chat_id are required")
		}
		if cfg.APIBase != "" {
			if err := validateHTTPURL(cfg.APIBase); err != nil {
				return nil, fmt.Errorf("invalid telegram api_base: %w", err)
			}
		}
		return json.Marshal(cfg)
	default:
		return nil, fmt.Errorf("unsupported channel kind: %s", kind)
	}
}

// MergeChannelConfigForPatch merges incoming channel config updates while preserving masked or omitted secrets.
func MergeChannelConfigForPatch(kind string, existingRaw []byte, patchRaw json.RawMessage) ([]byte, error) {
	switch kind {
	case ChannelWebhook:
		var prev, next WebhookConfig
		_ = json.Unmarshal(existingRaw, &prev)
		if err := json.Unmarshal(patchRaw, &next); err != nil {
			return nil, err
		}
		if strings.TrimSpace(next.URL) == "" || strings.Contains(next.URL, "***") {
			next.URL = prev.URL
		}
		if strings.TrimSpace(next.Secret) == "" || next.Secret == "***" {
			next.Secret = prev.Secret
		}
		if next.Headers == nil {
			next.Headers = prev.Headers
		}
		merged, err := json.Marshal(next)
		if err != nil {
			return nil, err
		}
		return ValidateChannelConfig(kind, merged)
	case ChannelTelegram:
		var prev, next TelegramConfig
		_ = json.Unmarshal(existingRaw, &prev)
		if err := json.Unmarshal(patchRaw, &next); err != nil {
			return nil, err
		}
		if strings.TrimSpace(next.BotToken) == "" || strings.Contains(next.BotToken, "***") {
			next.BotToken = prev.BotToken
		}
		if strings.TrimSpace(next.ChatID) == "" {
			next.ChatID = prev.ChatID
		}
		if strings.TrimSpace(next.APIBase) == "" {
			next.APIBase = prev.APIBase
		}
		merged, err := json.Marshal(next)
		if err != nil {
			return nil, err
		}
		return ValidateChannelConfig(kind, merged)
	default:
		return nil, fmt.Errorf("unsupported channel kind: %s", kind)
	}
}

// MaskChannelConfig returns a strictly sanitized config representation safe for admin GET responses.
func MaskChannelConfig(kind string, raw []byte) map[string]any {
	switch kind {
	case ChannelWebhook:
		var cfg WebhookConfig
		_ = json.Unmarshal(raw, &cfg)
		maskedHeaders := make(map[string]string, len(cfg.Headers))
		for k := range cfg.Headers {
			maskedHeaders[k] = "***"
		}
		res := map[string]any{
			"url":        maskURL(cfg.URL),
			"has_secret": cfg.Secret != "",
		}
		if len(maskedHeaders) > 0 {
			res["headers"] = maskedHeaders
		}
		return res
	case ChannelTelegram:
		var cfg TelegramConfig
		_ = json.Unmarshal(raw, &cfg)
		res := map[string]any{
			"bot_token": maskSecret(cfg.BotToken),
			"chat_id":   cfg.ChatID,
		}
		if cfg.APIBase != "" {
			res["api_base"] = cfg.APIBase
		}
		return res
	default:
		return map[string]any{}
	}
}

// Send dispatches a notification payload using the decrypted channel configuration.
func (d *Dispatcher) Send(ctx context.Context, kind string, cfgBytes []byte, payload NotificationPayload) error {
	switch kind {
	case ChannelWebhook:
		var cfg WebhookConfig
		if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
			return err
		}
		return d.sendWebhook(ctx, cfg, payload)
	case ChannelTelegram:
		var cfg TelegramConfig
		if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
			return err
		}
		return d.sendTelegram(ctx, cfg, payload)
	default:
		return fmt.Errorf("unsupported channel kind: %s", kind)
	}
}

func (d *Dispatcher) sendWebhook(ctx context.Context, cfg WebhookConfig, payload NotificationPayload) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Pit-Viper-Alert/1.0")
	for k, v := range cfg.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	if cfg.Secret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.Secret))
		mac.Write(body)
		req.Header.Set("X-PitViper-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}

func (d *Dispatcher) sendTelegram(ctx context.Context, cfg TelegramConfig, payload NotificationPayload) error {
	base := cfg.APIBase
	if base == "" {
		base = defaultTelegramAPIBase
	}
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", base, cfg.BotToken)

	tag := "FIRING"
	switch payload.Event {
	case "resolved":
		tag = "RESOLVED"
	case "test":
		tag = "TEST"
	}
	text := fmt.Sprintf("[Pit-Viper %s]\n%s", tag, payload.Message)
	if payload.NodeName != "" {
		text = fmt.Sprintf("[Pit-Viper %s] %s\n%s", tag, payload.NodeName, payload.Message)
	}

	reqBody, err := json.Marshal(map[string]any{
		"chat_id":                  cfg.ChatID,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram returned status %d", resp.StatusCode)
	}
	return nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("scheme must be http or https")
	}
	if u.Host == "" {
		return errors.New("host is required")
	}
	return nil
}

func maskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "***"
	}
	return s[:4] + "***" + s[len(s)-4:]
}

func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "***"
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" {
		return u.Scheme + "://" + u.Host + "/***"
	}
	return u.Scheme + "://" + u.Host
}
