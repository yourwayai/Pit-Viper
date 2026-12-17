package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckHealth(t *testing.T) {
	t.Run("healthy server", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" {
				t.Errorf("unexpected path %q", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}))
		defer server.Close()
		addr := strings.TrimPrefix(server.URL, "http://")
		if err := checkHealth(addr); err != nil {
			t.Fatalf("expected healthy check, got %v", err)
		}
	})

	t.Run("unhealthy status", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()
		if err := checkHealth(strings.TrimPrefix(server.URL, "http://")); err == nil || !strings.Contains(err.Error(), "status 503") {
			t.Fatalf("expected status error, got %v", err)
		}
	})

	t.Run("wildcard listen address maps to loopback", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				_ = conn.Close()
			}
		}()
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		// No HTTP handler is running, so the probe must fail rather than panic.
		if err := checkHealth("0.0.0.0:" + port); err == nil {
			t.Fatal("expected error against non-HTTP listener")
		}
	})

	t.Run("invalid listen address", func(t *testing.T) {
		if err := checkHealth("not-an-address"); err == nil {
			t.Fatal("expected split error")
		}
	})
}
