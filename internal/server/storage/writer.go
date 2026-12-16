package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/yourwayai/Pit-Viper/internal/protocol"
	"time"
)

var (
	// ErrIngestOverloaded indicates the bounded metric write queue is full (HTTP 503).
	ErrIngestOverloaded = errors.New("ingest write queue overloaded")
	// ErrStoreClosed indicates operations were attempted after Store.Close.
	ErrStoreClosed = errors.New("storage engine is closed")
)

// NodeRecord describes a registered monitored node persisted in SQLite.
type NodeRecord struct {
	ID                string
	Name              string
	AgentSecretEnc    []byte
	ReportIntervalSec int
	BillingResetDay   int
	BillingMode       string
	TrafficQuotaBytes int64
	PublicEnabled     bool
	PublicAlias       *string
	PublicRegion      string
	PublicSortOrder   int
	ProbeRevision     int64
	CreatedTS         int64
}

// MetricDetail stores rich btop-style breakdown telemetry (admin-only, omitted from public DTOs).
type MetricDetail struct {
	Containers      []protocol.ContainerMetric `json:"containers,omitempty"`
	DiskSMART       []protocol.DiskSMARTMetric `json:"disk_smart,omitempty"`
	CPUUserPct      float64                    `json:"cpu_user_pct,omitempty"`
	CPUSysPct       float64                    `json:"cpu_sys_pct,omitempty"`
	CPUIOWaitPct    float64                    `json:"cpu_iowait_pct,omitempty"`
	CPUStealPct     float64                    `json:"cpu_steal_pct,omitempty"`
	CoreCPUPcts     []float64                  `json:"core_cpu_pcts,omitempty"`
	MemCachedBytes  uint64                     `json:"mem_cached_bytes,omitempty"`
	MemBuffersBytes uint64                     `json:"mem_buffers_bytes,omitempty"`
	SwapUsedBytes   uint64                     `json:"swap_used_bytes,omitempty"`
	SwapTotalBytes  uint64                     `json:"swap_total_bytes,omitempty"`
	DiskReadRate    float64                    `json:"disk_read_rate,omitempty"`
	DiskWriteRate   float64                    `json:"disk_write_rate,omitempty"`
	Load5           float64                    `json:"load5,omitempty"`
	Load15          float64                    `json:"load15,omitempty"`
	TasksRunning    int                        `json:"tasks_running,omitempty"`
	TasksTotal      int                        `json:"tasks_total,omitempty"`
	UptimeSec       uint64                     `json:"uptime_sec,omitempty"`
	TempC           float64                    `json:"temp_c,omitempty"`
}

// MetricPoint represents a single aggregated host telemetry sample to persist.
type MetricPoint struct {
	NodeID         string        `json:"node_id"`
	TS             int64         `json:"ts"`
	OSInfo         string        `json:"-"`
	CPUCores       int           `json:"-"`
	CPUAvgPct      float64       `json:"cpu_avg_pct"`
	CPUMaxPct      float64       `json:"cpu_max_pct"`
	MemAvgPct      float64       `json:"mem_avg_pct"`
	MemMaxPct      float64       `json:"mem_max_pct"`
	MemTotalBytes  uint64        `json:"-"`
	DiskAvgPct     float64       `json:"disk_avg_pct"`
	DiskMaxPct     float64       `json:"disk_max_pct"`
	DiskTotalBytes uint64        `json:"-"`
	Load1Avg       float64       `json:"load1_avg"`
	NetRxRate      float64       `json:"net_rx_rate"`
	NetTxRate      float64       `json:"net_tx_rate"`
	Detail         *MetricDetail `json:"detail,omitempty"`
	HasRawCounters bool          `json:"-"`
	RawRxBytes     uint64        `json:"-"`
	RawTxBytes     uint64        `json:"-"`
}

type writeRequest struct {
	point MetricPoint
	done  chan error
}

// UpsertNode creates or updates a node record through the single writer.
func (s *Store) UpsertNode(ctx context.Context, n NodeRecord) error {
	if n.ReportIntervalSec <= 0 {
		n.ReportIntervalSec = 30
	}
	if n.BillingResetDay < 1 || n.BillingResetDay > 28 {
		n.BillingResetDay = 1
	}
	if n.BillingMode == "" {
		n.BillingMode = "bidirectional"
	}
	if n.CreatedTS == 0 {
		n.CreatedTS = time.Now().Unix()
	}
	pubEnabled := 0
	if n.PublicEnabled {
		pubEnabled = 1
	}

	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO nodes (
				id, name, agent_secret_enc, report_interval_sec,
				billing_reset_day, billing_mode, traffic_quota_bytes,
				public_enabled, public_alias, public_region, public_sort_order, created_ts
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				name = excluded.name,
				agent_secret_enc = excluded.agent_secret_enc,
				report_interval_sec = excluded.report_interval_sec,
				billing_reset_day = excluded.billing_reset_day,
				billing_mode = excluded.billing_mode,
				traffic_quota_bytes = excluded.traffic_quota_bytes,
				public_enabled = excluded.public_enabled,
				public_alias = excluded.public_alias,
				public_region = excluded.public_region,
				public_sort_order = excluded.public_sort_order
		`, n.ID, n.Name, n.AgentSecretEnc, n.ReportIntervalSec,
			n.BillingResetDay, n.BillingMode, n.TrafficQuotaBytes,
			pubEnabled, n.PublicAlias, n.PublicRegion, n.PublicSortOrder, n.CreatedTS,
		)
		return err
	})
}

// SubmitMetric enqueues a metric point into the bounded single-writer queue and waits for batch commit.
// When the queue is saturated, it immediately returns ErrIngestOverloaded for HTTP 503 backpressure.
func (s *Store) SubmitMetric(ctx context.Context, pt MetricPoint) error {
	s.closeMu.Lock()
	closed := s.closed
	s.closeMu.Unlock()
	if closed {
		return ErrStoreClosed
	}

	req := writeRequest{
		point: pt,
		done:  make(chan error, 1),
	}

	select {
	case s.metricCh <- req:
	case <-s.stopCh:
		return ErrStoreClosed
	default:
		return ErrIngestOverloaded
	}

	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Store) writerLoop() {
	defer s.wg.Done()

	ticker := time.NewTicker(s.opts.FlushInterval)
	defer ticker.Stop()

	batch := make([]writeRequest, 0, s.opts.BatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		err := s.flushMetricBatch(context.Background(), batch)
		for _, req := range batch {
			req.done <- err
		}
		batch = batch[:0]
	}

	for {
		select {
		case req := <-s.metricCh:
			batch = append(batch, req)
			if len(batch) >= s.opts.BatchSize {
				flush()
			}
		case task := <-s.taskCh:
			// Flush any pending metrics first so tasks observe up-to-date raw rows.
			flush()
			task.done <- withTx(task.ctx, s.writeDB, task.fn)
		case <-ticker.C:
			flush()
		case <-s.stopCh:
			s.drainOnShutdown(&batch, flush)
			return
		}
	}
}

func (s *Store) drainOnShutdown(batch *[]writeRequest, flush func()) {
	for {
		select {
		case req := <-s.metricCh:
			*batch = append(*batch, req)
			if len(*batch) >= s.opts.BatchSize {
				flush()
			}
		case task := <-s.taskCh:
			flush()
			task.done <- withTx(task.ctx, s.writeDB, task.fn)
		default:
			flush()
			return
		}
	}
}

func (s *Store) flushMetricBatch(ctx context.Context, batch []writeRequest) error {
	return withTx(ctx, s.writeDB, func(tx *sql.Tx) error {
		insertMetricStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO metrics_raw (
				node_id, ts, cpu_avg_pct, cpu_max_pct, mem_avg_pct, mem_max_pct,
				disk_avg_pct, disk_max_pct, load1_avg, net_rx_rate, net_tx_rate, detail_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(node_id, ts) DO UPDATE SET
				cpu_avg_pct = excluded.cpu_avg_pct,
				cpu_max_pct = excluded.cpu_max_pct,
				mem_avg_pct = excluded.mem_avg_pct,
				mem_max_pct = excluded.mem_max_pct,
				disk_avg_pct = excluded.disk_avg_pct,
				disk_max_pct = excluded.disk_max_pct,
				load1_avg = excluded.load1_avg,
				net_rx_rate = excluded.net_rx_rate,
				net_tx_rate = excluded.net_tx_rate,
				detail_json = excluded.detail_json
		`)
		if err != nil {
			return err
		}
		defer func() { _ = insertMetricStmt.Close() }()

		updateSeenStmt, err := tx.PrepareContext(ctx, `
			UPDATE nodes SET
				last_seen_ts = MAX(last_seen_ts, ?),
				os_info = CASE WHEN ? != '' THEN ? ELSE os_info END,
				cpu_cores = CASE WHEN ? > 0 THEN ? ELSE cpu_cores END,
				mem_total_bytes = CASE WHEN ? > 0 THEN ? ELSE mem_total_bytes END,
				disk_total_bytes = CASE WHEN ? > 0 THEN ? ELSE disk_total_bytes END
			WHERE id = ?
		`)
		if err != nil {
			return err
		}
		defer func() { _ = updateSeenStmt.Close() }()

		for _, req := range batch {
			pt := req.point
			detailJSON := "{}"
			if pt.Detail != nil {
				if encoded, mErr := json.Marshal(pt.Detail); mErr == nil {
					detailJSON = string(encoded)
				}
			}
			if _, err := insertMetricStmt.ExecContext(ctx,
				pt.NodeID, pt.TS,
				pt.CPUAvgPct, pt.CPUMaxPct,
				pt.MemAvgPct, pt.MemMaxPct,
				pt.DiskAvgPct, pt.DiskMaxPct,
				pt.Load1Avg, pt.NetRxRate, pt.NetTxRate, detailJSON,
			); err != nil {
				return err
			}
			if _, err := updateSeenStmt.ExecContext(ctx,
				pt.TS,
				pt.OSInfo, pt.OSInfo,
				pt.CPUCores, pt.CPUCores,
				int64(pt.MemTotalBytes), int64(pt.MemTotalBytes),
				int64(pt.DiskTotalBytes), int64(pt.DiskTotalBytes),
				pt.NodeID,
			); err != nil {
				return err
			}
			if pt.HasRawCounters {
				if err := recordTrafficInTx(ctx, tx, pt.NodeID, pt.TS, pt.RawRxBytes, pt.RawTxBytes); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
