package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestOpenWALAndSchemaIdempotency(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pit-viper.db")

	s, err := Open(ctx, dbPath, Options{})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	var mode string
	if err := s.ReadDB().QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&mode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if mode != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q", mode)
	}

	var enabled int
	if err := s.ReadDB().QueryRowContext(ctx, `SELECT enabled FROM public_status_config WHERE id = 1`).Scan(&enabled); err != nil {
		t.Fatalf("query public_status_config: %v", err)
	}
	if enabled != 0 {
		t.Fatalf("expected public status disabled by default, got %d", enabled)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Re-opening existing DB must remain idempotent.
	s2, err := Open(ctx, dbPath, Options{})
	if err != nil {
		t.Fatalf("re-Open failed: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}

func TestConcurrent100NodesBatchWritesAndBackup(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pit-viper.db")

	s, err := Open(ctx, dbPath, Options{
		BatchSize:     100,
		FlushInterval: 10 * time.Millisecond,
		QueueCapacity: 2048,
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = s.Close() }()

	const nodeCount = 100
	const reportsPerNode = 10

	for i := range nodeCount {
		nodeID := fmt.Sprintf("node_%03d", i)
		if err := s.UpsertNode(ctx, NodeRecord{
			ID:             nodeID,
			Name:           nodeID,
			AgentSecretEnc: []byte("encrypted-secret"),
		}); err != nil {
			t.Fatalf("UpsertNode %s: %v", nodeID, err)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, nodeCount*reportsPerNode+1)
	baseTS := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC).Unix()

	for i := range nodeCount {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			nodeID := fmt.Sprintf("node_%03d", idx)
			for j := range reportsPerNode {
				err := s.SubmitMetric(ctx, MetricPoint{
					NodeID:         nodeID,
					TS:             baseTS + int64(j*30),
					CPUAvgPct:      float64(10 + j),
					CPUMaxPct:      float64(20 + j),
					MemAvgPct:      45.0,
					MemMaxPct:      50.0,
					DiskAvgPct:     30.0,
					DiskMaxPct:     30.0,
					Load1Avg:       0.5,
					HasRawCounters: true,
					RawRxBytes:     uint64(1000 + j*100),
					RawTxBytes:     uint64(2000 + j*200),
				})
				if err != nil {
					errCh <- fmt.Errorf("%s step %d: %w", nodeID, j, err)
					return
				}
			}
		}(i)
	}

	// Trigger hot VACUUM INTO backup concurrently while 100 nodes are actively writing.
	var backupPath string
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(5 * time.Millisecond)
		p, bErr := s.BackupToTempFile(ctx)
		if bErr != nil {
			errCh <- fmt.Errorf("BackupToTempFile: %w", bErr)
			return
		}
		backupPath = p
	}()

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent write/backup error: %v", err)
	}
	if backupPath == "" {
		t.Fatal("expected non-empty backupPath")
	}
	defer func() { _ = os.Remove(backupPath) }()

	var rawCount int
	if err := s.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM metrics_raw`).Scan(&rawCount); err != nil {
		t.Fatalf("count metrics_raw: %v", err)
	}
	if rawCount != nodeCount*reportsPerNode {
		t.Fatalf("expected %d rows in metrics_raw, got %d", nodeCount*reportsPerNode, rawCount)
	}

	// Verify exported backup integrity independently.
	backupDB, err := sql.Open("sqlite", buildSQLiteDSN(backupPath))
	if err != nil {
		t.Fatalf("open backup db: %v", err)
	}
	defer func() { _ = backupDB.Close() }()

	var integrity string
	if err := backupDB.QueryRowContext(ctx, `PRAGMA integrity_check;`).Scan(&integrity); err != nil {
		t.Fatalf("backup integrity_check: %v", err)
	}
	if integrity != "ok" {
		t.Fatalf("expected backup integrity_check=ok, got %q", integrity)
	}
}

func TestIngestQueueOverloadBackpressure(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "overload.db")

	s, err := Open(ctx, dbPath, Options{
		BatchSize:     10,
		FlushInterval: 20 * time.Millisecond,
		QueueCapacity: 1,
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = s.Close() }()

	if err := s.UpsertNode(ctx, NodeRecord{
		ID:             "n1",
		Name:           "n1",
		AgentSecretEnc: []byte("sec"),
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}

	// Pause the single writer goroutine deterministically via taskCh.
	writerEntered := make(chan struct{})
	releaseWriter := make(chan struct{})
	go func() {
		_ = s.execWriteTask(ctx, func(_ *sql.Tx) error {
			close(writerEntered)
			<-releaseWriter
			return nil
		})
	}()
	<-writerEntered

	// Fill the 1-slot bounded queue asynchronously.
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- s.SubmitMetric(ctx, MetricPoint{NodeID: "n1", TS: 1})
	}()

	// Wait until metricCh holds the queued request, then verify the next push returns ErrIngestOverloaded.
	deadline := time.Now().Add(time.Second)
	for len(s.metricCh) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	err = s.SubmitMetric(ctx, MetricPoint{NodeID: "n1", TS: 2})
	close(releaseWriter)
	if !errors.Is(err, ErrIngestOverloaded) {
		t.Fatalf("expected ErrIngestOverloaded, got %v", err)
	}
	if firstErr := <-firstDone; firstErr != nil {
		t.Fatalf("expected first queued metric to succeed after release, got %v", firstErr)
	}
}

func TestDownsampleAndPruneConsistency(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "downsample.db")

	s, err := Open(ctx, dbPath, Options{
		BatchSize:     10,
		FlushInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = s.Close() }()

	if err := s.UpsertNode(ctx, NodeRecord{
		ID:             "node_ds",
		Name:           "node_ds",
		AgentSecretEnc: []byte("sec"),
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	oldBucketBase := now.Add(-72 * 24 * time.Hour).Truncate(15 * time.Minute).Unix()
	recentTS := now.Add(-1 * time.Hour).Unix()

	points := []MetricPoint{
		{NodeID: "node_ds", TS: oldBucketBase + 30, CPUAvgPct: 20, CPUMaxPct: 30, MemAvgPct: 50, MemMaxPct: 55, DiskAvgPct: 40, DiskMaxPct: 40},
		{NodeID: "node_ds", TS: oldBucketBase + 60, CPUAvgPct: 40, CPUMaxPct: 80, MemAvgPct: 60, MemMaxPct: 70, DiskAvgPct: 40, DiskMaxPct: 40},
		{NodeID: "node_ds", TS: recentTS, CPUAvgPct: 15, CPUMaxPct: 20, MemAvgPct: 30, MemMaxPct: 35, DiskAvgPct: 40, DiskMaxPct: 40},
	}
	for _, pt := range points {
		if err := s.SubmitMetric(ctx, pt); err != nil {
			t.Fatalf("SubmitMetric: %v", err)
		}
	}

	if err := s.DownsampleAndPrune(ctx, now, 48*time.Hour, 100*24*time.Hour, 365*24*time.Hour); err != nil {
		t.Fatalf("DownsampleAndPrune L0->L1: %v", err)
	}

	var rawRemaining int
	if err := s.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM metrics_raw`).Scan(&rawRemaining); err != nil {
		t.Fatalf("count raw: %v", err)
	}
	if rawRemaining != 1 {
		t.Fatalf("expected 1 recent raw row remaining, got %d", rawRemaining)
	}

	var count15m int
	var cpuAvg, cpuMax float64
	if err := s.ReadDB().QueryRowContext(ctx, `
		SELECT sample_count, cpu_avg_pct, cpu_max_pct FROM metrics_15m WHERE node_id = 'node_ds'
	`).Scan(&count15m, &cpuAvg, &cpuMax); err != nil {
		t.Fatalf("query metrics_15m: %v", err)
	}
	if count15m != 2 || cpuAvg != 30 || cpuMax != 80 {
		t.Fatalf("unexpected L1 rollup: count=%d avg=%.2f max=%.2f", count15m, cpuAvg, cpuMax)
	}

	// Roll L1 (72 days old) into L2 with 48h L1 retention.
	if err := s.DownsampleAndPrune(ctx, now, 48*time.Hour, 48*time.Hour, 365*24*time.Hour); err != nil {
		t.Fatalf("DownsampleAndPrune L1->L2: %v", err)
	}

	var l1Remaining int
	if err := s.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM metrics_15m`).Scan(&l1Remaining); err != nil {
		t.Fatalf("count metrics_15m: %v", err)
	}
	if l1Remaining != 0 {
		t.Fatalf("expected 0 L1 rows remaining, got %d", l1Remaining)
	}

	var count1d int
	var cpu1dAvg, cpu1dMax float64
	if err := s.ReadDB().QueryRowContext(ctx, `
		SELECT sample_count, cpu_avg_pct, cpu_max_pct FROM metrics_1d WHERE node_id = 'node_ds'
	`).Scan(&count1d, &cpu1dAvg, &cpu1dMax); err != nil {
		t.Fatalf("query metrics_1d: %v", err)
	}
	if count1d != 2 || cpu1dAvg != 30 || cpu1dMax != 80 {
		t.Fatalf("unexpected L2 rollup: count=%d avg=%.2f max=%.2f", count1d, cpu1dAvg, cpu1dMax)
	}

	auto, err := s.QueryNodeMetricsSpan(ctx, "node_ds", now.Add(-100*24*time.Hour).Unix(), now.Unix(), now.Unix(), HistoryAuto)
	if err != nil {
		t.Fatalf("auto history query: %v", err)
	}
	if len(auto) != 2 {
		t.Fatalf("auto history should combine one L2 bucket and one L0 point, got %d", len(auto))
	}
	l0, err := s.QueryNodeMetricsSpan(ctx, "node_ds", now.Add(-100*24*time.Hour).Unix(), now.Unix(), now.Unix(), HistoryL0)
	if err != nil || len(l0) != 1 {
		t.Fatalf("L0 history count=%d err=%v", len(l0), err)
	}
	l2, err := s.QueryNodeMetricsSpan(ctx, "node_ds", now.Add(-100*24*time.Hour).Unix(), now.Unix(), now.Unix(), HistoryL2)
	if err != nil || len(l2) != 1 {
		t.Fatalf("L2 history count=%d err=%v", len(l2), err)
	}
}

func TestTrafficBillingRebootCounterReset(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "traffic.db")

	s, err := Open(ctx, dbPath, Options{
		BatchSize:     1,
		FlushInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = s.Close() }()

	if err := s.UpsertNode(ctx, NodeRecord{
		ID:              "node_vps",
		Name:            "node_vps",
		AgentSecretEnc:  []byte("sec"),
		BillingResetDay: 10,
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}

	ts := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC).Unix()
	expectedCycle := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).Unix()
	if got := ComputeCycleStart(time.Unix(ts, 0), 10); got != expectedCycle {
		t.Fatalf("ComputeCycleStart mismatch: got %d, want %d", got, expectedCycle)
	}
	prevCycle := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC).Unix()
	if got := ComputeCycleStart(time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC), 10); got != prevCycle {
		t.Fatalf("ComputeCycleStart before reset day mismatch: got %d, want %d", got, prevCycle)
	}

	reports := []struct {
		offset int64
		rawRx  uint64
		rawTx  uint64
	}{
		{0, 1000, 2000},  // baseline -> used 0 / 0
		{30, 1500, 2800}, // +500 / +800 -> used 500 / 800
		{60, 120, 300},   // reboot reset -> +120 / +300 -> used 620 / 1100
		{90, 420, 700},   // post-reboot -> +300 / +400 -> used 920 / 1500
	}
	for _, r := range reports {
		if err := s.SubmitMetric(ctx, MetricPoint{
			NodeID:         "node_vps",
			TS:             ts + r.offset,
			HasRawCounters: true,
			RawRxBytes:     r.rawRx,
			RawTxBytes:     r.rawTx,
		}); err != nil {
			t.Fatalf("SubmitMetric offset %d: %v", r.offset, err)
		}
	}

	var usedRx, usedTx uint64
	if err := s.ReadDB().QueryRowContext(ctx, `
		SELECT used_rx_bytes, used_tx_bytes
		FROM traffic_billing_cycles
		WHERE node_id = 'node_vps' AND cycle_start_ts = ?
	`, expectedCycle).Scan(&usedRx, &usedTx); err != nil {
		t.Fatalf("query traffic_billing_cycles: %v", err)
	}
	if usedRx != 920 || usedTx != 1500 {
		t.Fatalf("expected usedRx=920, usedTx=1500 after reboot correction, got rx=%d tx=%d", usedRx, usedTx)
	}
}
