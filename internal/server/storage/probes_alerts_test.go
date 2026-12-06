package storage

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

func TestProbesCRUDLimitsAndOwnership(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "probes.db"), Options{BatchSize: 1, FlushInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	if err := s.UpsertNode(ctx, NodeRecord{ID: "n1", Name: "n1", AgentSecretEnc: []byte("s1"), PublicEnabled: true}); err != nil {
		t.Fatalf("UpsertNode n1: %v", err)
	}
	if err := s.UpsertNode(ctx, NodeRecord{ID: "n2", Name: "n2", AgentSecretEnc: []byte("s2"), PublicEnabled: false}); err != nil {
		t.Fatalf("UpsertNode n2: %v", err)
	}

	// Fill up to MaxProbesPerNode (32) and verify 33rd is rejected.
	for i := range protocol.MaxProbesPerNode {
		p, err := s.CreateProbe(ctx, ProbeRecord{
			ID:          fmt.Sprintf("prb_%02d", i),
			NodeID:      "n1",
			Name:        fmt.Sprintf("HTTP %d", i),
			Kind:        "http",
			Target:      "https://example.com",
			IntervalSec: 5, // should clamp to 15
			TimeoutMS:   1000,
		})
		if err != nil {
			t.Fatalf("CreateProbe %d: %v", i, err)
		}
		if p.IntervalSec != protocol.MinProbeIntervalSec {
			t.Fatalf("expected interval clamped to %d, got %d", protocol.MinProbeIntervalSec, p.IntervalSec)
		}
	}

	if _, err := s.CreateProbe(ctx, ProbeRecord{
		ID: "prb_overflow", NodeID: "n1", Name: "Overflow", Kind: "tcp", Target: "1.1.1.1:443", IntervalSec: 30,
	}); !errors.Is(err, ErrProbeLimitExceeded) {
		t.Fatalf("expected ErrProbeLimitExceeded, got %v", err)
	}

	p2, err := s.CreateProbe(ctx, ProbeRecord{
		ID: "prb_n2", NodeID: "n2", Name: "Private TCP", Kind: "tcp", Target: "10.0.0.1:22", IntervalSec: 30,
	})
	if err != nil {
		t.Fatalf("CreateProbe n2: %v", err)
	}

	// Recording result for n2's probe under n1 must be ignored!
	now := time.Now().Unix()
	days := 12
	if err := s.RecordProbeResults(ctx, "n1", []ProbeResultRecord{
		{ProbeID: "prb_00", TS: now, OK: true, LatencyMS: 22, TLSExpireDays: &days},
		{ProbeID: p2.ID, TS: now, OK: false, LatencyMS: 999},
	}); err != nil {
		t.Fatalf("RecordProbeResults: %v", err)
	}

	resN2, err := s.QueryProbeResults(ctx, p2.ID, now-60, now+60)
	if err != nil || len(resN2) != 0 {
		t.Fatalf("expected 0 results for spoofed n2 probe_id, got %d (err=%v)", len(resN2), err)
	}

	pubProbes, err := s.ListPublicProbesByNode(ctx)
	if err != nil {
		t.Fatalf("ListPublicProbesByNode: %v", err)
	}
	if len(pubProbes["n1"]) != 1 || pubProbes["n1"][0].Name != "HTTP 0" || pubProbes["n1"][0].LatencyMS != 22 {
		t.Fatalf("unexpected public probes for n1: %+v", pubProbes["n1"])
	}
	if len(pubProbes["n2"]) != 0 {
		t.Fatalf("private node n2 must not appear in public probes")
	}

	// Delete probe bumps revision
	revBefore, _, err := s.GetNodeProbeTargets(ctx, "n1")
	if err != nil {
		t.Fatalf("GetNodeProbeTargets: %v", err)
	}
	if err := s.DeleteProbe(ctx, "prb_00"); err != nil {
		t.Fatalf("DeleteProbe: %v", err)
	}
	revAfter, targetsAfter, err := s.GetNodeProbeTargets(ctx, "n1")
	if err != nil {
		t.Fatalf("GetNodeProbeTargets after delete: %v", err)
	}
	if revAfter != revBefore+1 || len(targetsAfter) != protocol.MaxProbesPerNode-1 {
		t.Fatalf("unexpected rev/targets after delete: rev %d->%d, len=%d", revBefore, revAfter, len(targetsAfter))
	}
}

func TestAlertChannelsRulesAndEventsStorage(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "alerts.db"), Options{BatchSize: 1, FlushInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	if err := s.UpsertNode(ctx, NodeRecord{ID: "n1", Name: "alpha", AgentSecretEnc: []byte("sec")}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}

	if err := s.UpsertAlertChannel(ctx, AlertChannelRecord{
		ID: "ch_1", Name: "Ops Webhook", Kind: "webhook", ConfigEnc: []byte("enc"), Enabled: true, CreatedTS: 100,
	}); err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}
	channels, err := s.ListAlertChannels(ctx)
	if err != nil || len(channels) != 1 || channels[0].Name != "Ops Webhook" {
		t.Fatalf("unexpected channels: %+v (err=%v)", channels, err)
	}

	if err := s.UpsertAlertRule(ctx, AlertRuleRecord{
		ID: "rule_1", Metric: "cpu", Threshold: 85, DurationSec: 60, CooldownSec: 300, Enabled: true,
	}); err != nil {
		t.Fatalf("UpsertAlertRule: %v", err)
	}

	if err := s.InsertAlertEvent(ctx, AlertEventRecord{
		ID: "ev_1", RuleID: "rule_1", NodeID: "n1", Status: "firing", Message: "cpu high", FiredTS: 1000,
	}); err != nil {
		t.Fatalf("InsertAlertEvent: %v", err)
	}

	firing, err := s.ListFiringAlertEvents(ctx)
	if err != nil || len(firing) != 1 || firing[0].NodeName != "alpha" || firing[0].Metric != "cpu" {
		t.Fatalf("unexpected firing events: %+v (err=%v)", firing, err)
	}

	if err := s.ResolveAlertEvents(ctx, "rule_1", "n1", 1200); err != nil {
		t.Fatalf("ResolveAlertEvents: %v", err)
	}
	firingAfter, err := s.ListFiringAlertEvents(ctx)
	if err != nil || len(firingAfter) != 0 {
		t.Fatalf("expected 0 firing events after resolve, got %+v (err=%v)", firingAfter, err)
	}
	all, err := s.ListAlertEvents(ctx, "n1", "resolved", 10)
	if err != nil || len(all) != 1 || all[0].ResolvedTS != 1200 {
		t.Fatalf("expected 1 resolved event, got %+v (err=%v)", all, err)
	}
}
