//go:build lite

package transport

import "testing"

func TestExtractUpdateProbes(t *testing.T) {
	raw := []byte(`{"accepted":true,"commands":[{"v":1,"type":"update_probes","ts":1764932400,"payload":{"revision":4,"probes":[{"id":"prb_1","kind":"https","target":"https://example.com/health?a=1","interval_sec":5,"timeout_ms":3000},{"id":"prb_2","kind":"tcp","target":"1.1.1.1:443","interval_sec":60,"timeout_ms":5000}]}}]}`)

	payload, ok := extractUpdateProbes(raw)
	if !ok {
		t.Fatal("expected extractUpdateProbes to match")
	}
	if payload.Revision != 4 || len(payload.Probes) != 2 {
		t.Fatalf("unexpected payload: %+v", payload)
	}
	if payload.Probes[0].IntervalSec != 15 {
		t.Fatalf("expected interval_sec clamped to 15, got %d", payload.Probes[0].IntervalSec)
	}
	if payload.Probes[0].Target != "https://example.com/health?a=1" {
		t.Fatalf("unexpected target: %q", payload.Probes[0].Target)
	}
	if payload.Probes[1].Kind != "tcp" || payload.Probes[1].Target != "1.1.1.1:443" {
		t.Fatalf("unexpected second probe: %+v", payload.Probes[1])
	}

	empty := []byte(`{"accepted":true,"commands":[{"v":1,"type":"update_probes","ts":1764932400,"payload":{"revision":5,"probes":[]}}]}`)
	cleared, ok := extractUpdateProbes(empty)
	if !ok || cleared.Revision != 5 || len(cleared.Probes) != 0 {
		t.Fatalf("expected empty probes revision 5, got %+v (ok=%v)", cleared, ok)
	}
}
