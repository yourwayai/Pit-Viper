//go:build !lite

// Package transport implements outbound-only HMAC-signed agent transport over HTTPS POST (and WS in v0.2).
package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

// Client sends signed read-only telemetry reports to pit-viper-server.
type Client struct {
	serverURL  string
	nodeID     string
	secret     []byte
	httpClient *http.Client
}

// NewClient creates an outbound-only agent transport client.
func NewClient(serverURL, nodeID, secret string) *Client {
	return &Client{
		serverURL: strings.TrimRight(serverURL, "/"),
		nodeID:    nodeID,
		secret:    []byte(secret),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// PostReport sends a signed Envelope to POST /agent/report and filters downlink commands against the read-only whitelist.
func (c *Client) PostReport(ctx context.Context, env protocol.Envelope) (protocol.FallbackReportResponse, error) {
	body, err := json.Marshal(env)
	if err != nil {
		return protocol.FallbackReportResponse{}, err
	}
	if len(body) > protocol.MaxAgentPayloadBytes {
		return protocol.FallbackReportResponse{}, fmt.Errorf("payload exceeds %d bytes", protocol.MaxAgentPayloadBytes)
	}

	nonce, err := randomHexNonce(16)
	if err != nil {
		return protocol.FallbackReportResponse{}, err
	}
	ts := time.Now().Unix()
	canonical := protocol.CanonicalString(http.MethodPost, protocol.AgentReportPath, c.nodeID, ts, nonce, body)
	sig := protocol.Sign(c.secret, canonical)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.serverURL+protocol.AgentReportPath, bytes.NewReader(body))
	if err != nil {
		return protocol.FallbackReportResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(protocol.HeaderNodeID, c.nodeID)
	req.Header.Set(protocol.HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(protocol.HeaderNonce, nonce)
	req.Header.Set(protocol.HeaderSignature, sig)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return protocol.FallbackReportResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, protocol.MaxAgentPayloadBytes))
	if err != nil {
		return protocol.FallbackReportResponse{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return protocol.FallbackReportResponse{}, fmt.Errorf("server returned status %d", resp.StatusCode)
	}

	var out protocol.FallbackReportResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return protocol.FallbackReportResponse{}, err
	}

	// Enforce read-only downlink whitelist on the client side regardless of server response.
	filtered := out.Commands[:0]
	for _, cmd := range out.Commands {
		if protocol.IsAllowedDownlinkCommand(cmd.Type) {
			filtered = append(filtered, cmd)
		}
	}
	out.Commands = filtered
	return out, nil
}

func randomHexNonce(numBytes int) (string, error) {
	if numBytes < 16 || numBytes > 32 {
		return "", errors.New("nonce length must be between 16 and 32 bytes")
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
