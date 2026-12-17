//go:build !lite

package collector

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newTestContainerCollector(t *testing.T, handler http.HandlerFunc) *SocketProxyContainerCollector {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return &SocketProxyContainerCollector{baseURL: server.URL, client: &http.Client{Timeout: 2 * time.Second}}
}

func TestContainerCollectorCollect(t *testing.T) {
	collector := newTestContainerCollector(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			if r.URL.Query().Get("all") != "0" {
				t.Errorf("expected all=0 query, got %q", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`[` +
				`{"Id":"abcdef0123456789","Names":["/web"],"State":"running"},` +
				`{"Id":"1234567890abcdef","State":"running"},` +
				`{"Id":"deadbeef0000","Names":["/broken"],"State":"running"},` +
				`{"Id":"","Names":["/skip"],"State":"running"}]`))
		case "/containers/abcdef0123456789/stats":
			if r.URL.Query().Get("stream") != "false" || r.URL.Query().Get("one-shot") != "true" {
				t.Errorf("unexpected stats query %q", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"cpu_stats":{"cpu_usage":{"total_usage":300},"system_cpu_usage":2000,"online_cpus":2},` +
				`"precpu_stats":{"cpu_usage":{"total_usage":100},"system_cpu_usage":1000},` +
				`"memory_stats":{"usage":512,"limit":1024}}`))
		case "/containers/1234567890abcdef/stats":
			_, _ = w.Write([]byte(`{"cpu_stats":{"cpu_usage":{"total_usage":50,"percpu_usage":[1,2,3,4]},"system_cpu_usage":500,"online_cpus":0},` +
				`"precpu_stats":{"cpu_usage":{"total_usage":50},"system_cpu_usage":400},` +
				`"memory_stats":{"usage":100,"limit":0}}`))
		case "/containers/deadbeef0000/stats":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	snapshots, err := collector.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(snapshots) != 2 {
		t.Fatalf("expected 2 snapshots (one stats failure skipped), got %d: %+v", len(snapshots), snapshots)
	}
	first := snapshots[0]
	if first.Name != "web" || first.State != "running" {
		t.Fatalf("unexpected first snapshot metadata: %+v", first)
	}
	if math.Abs(first.CPUPct-40) > 0.001 {
		t.Fatalf("expected cpu 40%%, got %v", first.CPUPct)
	}
	if math.Abs(first.MemPct-50) > 0.001 {
		t.Fatalf("expected mem 50%%, got %v", first.MemPct)
	}
	second := snapshots[1]
	if second.Name != "1234567890ab" {
		t.Fatalf("expected truncated ID fallback name, got %q", second.Name)
	}
	if second.CPUPct != 0 || second.MemPct != 0 {
		t.Fatalf("expected zero metrics when deltas are zero/limit missing, got %+v", second)
	}
}

func TestContainerCollectorDisabledAndErrors(t *testing.T) {
	disabled := &SocketProxyContainerCollector{}
	if out, err := disabled.Collect(context.Background()); err != nil || out != nil {
		t.Fatalf("disabled collector should return nil,nil; got %v, %v", out, err)
	}

	failing := newTestContainerCollector(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	if _, err := failing.Collect(context.Background()); err == nil {
		t.Fatal("expected non-200 list error")
	}

	badJSON := newTestContainerCollector(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`not-json`))
	})
	if _, err := badJSON.Collect(context.Background()); err == nil {
		t.Fatal("expected decode error")
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	// Collector returns early with context error once it checks ctx between containers.
	slow := newTestContainerCollector(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"Id":"abc","Names":["/a"]}]`))
	})
	if _, err := slow.Collect(cancelledCtx); err == nil {
		t.Fatal("expected context cancellation error")
	}
}
