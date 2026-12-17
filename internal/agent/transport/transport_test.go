//go:build !lite

package transport

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

func TestPostReportSignsRequestAndFiltersCommands(t *testing.T) {
	const (
		nodeID = "node_test"
		secret = "super-secret-agent-key"
	)
	var gotPath, gotMethod string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		ts, err := strconv.ParseInt(r.Header.Get(protocol.HeaderTimestamp), 10, 64)
		if err != nil {
			t.Errorf("parse timestamp: %v", err)
			return
		}
		if r.Header.Get(protocol.HeaderNodeID) != nodeID {
			t.Errorf("unexpected node header %q", r.Header.Get(protocol.HeaderNodeID))
		}
		canonical := protocol.CanonicalString(r.Method, r.URL.Path, nodeID, ts, r.Header.Get(protocol.HeaderNonce), body)
		if err := protocol.VerifySignature([]byte(secret), canonical, r.Header.Get(protocol.HeaderSignature)); err != nil {
			t.Errorf("signature verification failed: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true,"commands":[` +
			`{"v":1,"type":"ping","ts":1},` +
			`{"v":1,"type":"exec","ts":2},` +
			`{"v":1,"type":"set_stream","ts":3}]}`))
	}))
	defer server.Close()

	client := NewClient(server.URL+"/", nodeID, secret)
	out, err := client.PostReport(context.Background(), protocol.Envelope{
		Version: protocol.ProtocolVersion,
		Type:    protocol.MsgMetricReport,
		TS:      time.Now().Unix(),
		Payload: json.RawMessage(`{"ts":1}`),
	})
	if err != nil {
		t.Fatalf("PostReport: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != protocol.AgentReportPath {
		t.Fatalf("unexpected request %s %s", gotMethod, gotPath)
	}
	if !out.Accepted {
		t.Fatal("expected accepted response")
	}
	if len(out.Commands) != 2 {
		t.Fatalf("expected 2 whitelisted commands, got %d: %+v", len(out.Commands), out.Commands)
	}
	if out.Commands[0].Type != protocol.CmdPing || out.Commands[1].Type != protocol.CmdSetStream {
		t.Fatalf("unexpected filtered commands: %+v", out.Commands)
	}
}

func TestPostReportErrors(t *testing.T) {
	t.Run("non-200 status", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"UNAUTHORIZED"}}`))
		}))
		defer server.Close()
		client := NewClient(server.URL, "node", "secret")
		_, err := client.PostReport(context.Background(), protocol.Envelope{Version: 1, Type: protocol.MsgHello})
		if err == nil || !strings.Contains(err.Error(), "status 401") {
			t.Fatalf("expected status error, got %v", err)
		}
	})

	t.Run("malformed response json", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not-json"))
		}))
		defer server.Close()
		client := NewClient(server.URL, "node", "secret")
		if _, err := client.PostReport(context.Background(), protocol.Envelope{Version: 1, Type: protocol.MsgHello}); err == nil {
			t.Fatal("expected decode error")
		}
	})

	t.Run("payload exceeds limit", func(t *testing.T) {
		client := NewClient("http://127.0.0.1:1", "node", "secret")
		oversized := json.RawMessage(`"` + strings.Repeat("a", protocol.MaxAgentPayloadBytes) + `"`)
		if _, err := client.PostReport(context.Background(), protocol.Envelope{Version: 1, Type: protocol.MsgMetricReport, Payload: oversized}); err == nil || !strings.Contains(err.Error(), "payload exceeds") {
			t.Fatalf("expected payload size error, got %v", err)
		}
	})

	t.Run("connection error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		url := server.URL
		server.Close()
		client := NewClient(url, "node", "secret")
		if _, err := client.PostReport(context.Background(), protocol.Envelope{Version: 1, Type: protocol.MsgHello}); err == nil {
			t.Fatal("expected connection error")
		}
	})
}

func TestDialWebSocketRejectsInvalidScheme(t *testing.T) {
	client := NewClient("ftp://example.invalid", "node", "secret")
	if _, err := client.DialWebSocket(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid websocket server URL") {
		t.Fatalf("expected invalid websocket URL error, got %v", err)
	}
}

func TestRunWebSocketRelaysFramesAndFiltersCommands(t *testing.T) {
	const (
		nodeID = "node_ws"
		secret = "ws-secret"
	)
	receivedFrame := make(chan string, 1)
	signatureOK := make(chan bool, 1)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/ws" {
			http.NotFound(w, r)
			return
		}
		ts, err := strconv.ParseInt(r.Header.Get(protocol.HeaderTimestamp), 10, 64)
		if err != nil {
			signatureOK <- false
			http.Error(w, "bad timestamp", http.StatusUnauthorized)
			return
		}
		canonical := protocol.CanonicalString(http.MethodGet, "/agent/ws", nodeID, ts, r.Header.Get(protocol.HeaderNonce), nil)
		signatureOK <- protocol.VerifySignature([]byte(secret), canonical, r.Header.Get(protocol.HeaderSignature)) == nil

		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()
		ctx := r.Context()
		_ = conn.Write(ctx, websocket.MessageText, []byte(`{"v":1,"type":"ping","ts":1}`))
		_ = conn.Write(ctx, websocket.MessageText, []byte(`{"v":1,"type":"exec","ts":2}`))
		_, b, err := conn.Read(ctx)
		if err == nil {
			receivedFrame <- string(b)
		}
	}))
	defer server.Close()

	client := NewClient(server.URL, nodeID, secret)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	outgoing := make(chan []byte, 1)
	commands := make(chan protocol.DownlinkCommand, 4)
	done := make(chan struct{})
	go func() {
		client.RunWebSocket(ctx, outgoing, commands)
		close(done)
	}()

	select {
	case ok := <-signatureOK:
		if !ok {
			t.Fatal("websocket dial signature verification failed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for websocket dial")
	}

	select {
	case cmd := <-commands:
		if cmd.Type != protocol.CmdPing {
			t.Fatalf("expected ping command, got %q", cmd.Type)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for downlink command")
	}
	select {
	case cmd := <-commands:
		t.Fatalf("disallowed command leaked through: %q", cmd.Type)
	case <-time.After(100 * time.Millisecond):
	}

	outgoing <- []byte(`{"v":1,"type":"metric_report","ts":3}`)
	select {
	case frame := <-receivedFrame:
		if !strings.Contains(frame, "metric_report") {
			t.Fatalf("unexpected frame received by server: %s", frame)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for outgoing frame")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("RunWebSocket did not exit after context cancellation")
	}
}

func TestRandomHexNonce(t *testing.T) {
	for _, n := range []int{16, 24, 32} {
		nonce, err := randomHexNonce(n)
		if err != nil {
			t.Fatalf("randomHexNonce(%d): %v", n, err)
		}
		if len(nonce) != n*2 {
			t.Fatalf("randomHexNonce(%d) length = %d, want %d", n, len(nonce), n*2)
		}
	}
	for _, n := range []int{0, 15, 33} {
		if _, err := randomHexNonce(n); err == nil {
			t.Fatalf("randomHexNonce(%d) expected error", n)
		}
	}
}
