package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthzAndPublicDisabled(t *testing.T) {
	h := NewRouter(Options{PublicEnabled: false})

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != `{"status":"ok"}` {
		t.Fatalf("unexpected /healthz body: %s", rec.Body.String())
	}

	pubReq := httptest.NewRequest(http.MethodGet, "/api/v1/public/status", nil)
	pubRec := httptest.NewRecorder()
	h.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when public page disabled, got %d", pubRec.Code)
	}
}

func TestPublicStatusDTOSanitizationGolden(t *testing.T) {
	cpu := 12.5
	mem := 48.0
	h := NewRouter(Options{
		PublicEnabled: true,
		PublicStatus: PublicStatusResponse{
			SiteTitle: "Pit-Viper Status",
			Theme:     "dark",
			Nodes: []PublicNodeView{
				{
					Alias:        "tokyo-edge-1",
					Region:       "JP",
					Online:       true,
					Uptime24hPct: 99.95,
					CPUPct:       &cpu,
					MemPct:       &mem,
					Probes: []PublicProbeSummary{
						{Name: "Main API", OK: true, LatencyMS: 18},
					},
				},
			},
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/public/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body := rec.Body.String()
	var decoded map[string]any
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("invalid json: %v", err)
	}

	forbiddenKeys := []string{
		"hostname", "ip", "os_name", "arch", "cpu_model",
		"mem_total_bytes", "disk_total_bytes", "container_name",
		"target", "agent_secret",
	}
	for _, key := range forbiddenKeys {
		if strings.Contains(body, `"`+key+`"`) {
			t.Fatalf("forbidden key %q leaked in public response: %s", key, body)
		}
	}
}
