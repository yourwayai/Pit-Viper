package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// ErrNodeNotFound indicates the requested node ID does not exist.
var ErrNodeNotFound = errors.New("node not found")

// SessionRecord stores an authenticated admin session.
type SessionRecord struct {
	ID        string
	UserID    string
	CSRFToken string
	ExpiresTS int64
	CreatedTS int64
}

// PublicConfig holds the singleton public status page settings.
type PublicConfig struct {
	Enabled      bool   `json:"enabled"`
	SiteTitle    string `json:"site_title"`
	Announcement string `json:"announcement"`
	Theme        string `json:"theme"`
}

// NodeSummary combines node metadata with its latest host telemetry and current billing cycle usage.
type NodeSummary struct {
	ID                string       `json:"id"`
	Name              string       `json:"name"`
	Online            bool         `json:"online"`
	ReportIntervalSec int          `json:"report_interval_sec"`
	BillingResetDay   int          `json:"billing_reset_day"`
	BillingMode       string       `json:"billing_mode"`
	TrafficQuotaBytes int64        `json:"traffic_quota_bytes"`
	UsedRxBytes       uint64       `json:"used_rx_bytes"`
	UsedTxBytes       uint64       `json:"used_tx_bytes"`
	TrafficUsedPct    *float64     `json:"traffic_used_pct,omitempty"`
	PublicEnabled     bool         `json:"public_enabled"`
	PublicAlias       string       `json:"public_alias,omitempty"`
	PublicRegion      string       `json:"public_region,omitempty"`
	PublicSortOrder   int          `json:"public_sort_order"`
	OSInfo            string       `json:"os_info,omitempty"`
	CPUCores          int          `json:"cpu_cores"`
	MemTotalBytes     uint64       `json:"mem_total_bytes"`
	DiskTotalBytes    uint64       `json:"disk_total_bytes"`
	ProbeRevision     int64        `json:"probe_revision"`
	LastSeenTS        int64        `json:"last_seen_ts"`
	CreatedTS         int64        `json:"created_ts"`
	LatestMetric      *MetricPoint `json:"latest_metric,omitempty"`
}

// PublicProbeSnapshot contains strictly non-sensitive probe status for public projection.
type PublicProbeSnapshot struct {
	Name      string
	OK        bool
	LatencyMS int64
}

// PublicNodeSnapshot contains strictly non-sensitive metrics for public status projection.
type PublicNodeSnapshot struct {
	NodeID         string
	Alias          string
	Region         string
	Online         bool
	CPUPct         *float64
	MemPct         *float64
	DiskPct        *float64
	TrafficUsedPct *float64
	Probes         []PublicProbeSnapshot
}

// EnsureAdminUser creates or updates the default single-admin user row.
func (s *Store) EnsureAdminUser(ctx context.Context, id, username, passwordHash string) error {
	now := time.Now().Unix()
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO users (id, username, password_hash, created_ts)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				username = excluded.username,
				password_hash = excluded.password_hash
		`, id, username, passwordHash, now)
		return err
	})
}

// CreateSession persists an admin login session.
func (s *Store) CreateSession(ctx context.Context, sess SessionRecord) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO sessions (id, user_id, csrf_token, expires_ts, created_ts)
			VALUES (?, ?, ?, ?, ?)
		`, sess.ID, sess.UserID, sess.CSRFToken, sess.ExpiresTS, sess.CreatedTS)
		return err
	})
}

// GetSession retrieves an active, non-expired session by ID.
func (s *Store) GetSession(ctx context.Context, id string, nowUnix int64) (SessionRecord, bool, error) {
	var sess SessionRecord
	err := s.readDB.QueryRowContext(ctx, `
		SELECT id, user_id, csrf_token, expires_ts, created_ts
		FROM sessions
		WHERE id = ? AND expires_ts > ?
	`, id, nowUnix).Scan(&sess.ID, &sess.UserID, &sess.CSRFToken, &sess.ExpiresTS, &sess.CreatedTS)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionRecord{}, false, nil
	}
	if err != nil {
		return SessionRecord{}, false, err
	}
	return sess, true, nil
}

// DeleteSession removes a session row on logout.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
		return err
	})
}

// DeleteExpiredSessions prunes sessions whose expiration timestamp is at or before nowUnix.
func (s *Store) DeleteExpiredSessions(ctx context.Context, nowUnix int64) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_ts <= ?`, nowUnix)
		return err
	})
}

// GetNodeByID fetches a node record by ID.
func (s *Store) GetNodeByID(ctx context.Context, id string) (NodeRecord, error) {
	var n NodeRecord
	var pubEnabled int
	var pubAlias sql.NullString
	err := s.readDB.QueryRowContext(ctx, `
		SELECT id, name, agent_secret_enc, report_interval_sec,
		       billing_reset_day, billing_mode, traffic_quota_bytes,
		       public_enabled, public_alias, public_region, public_sort_order, probe_revision, created_ts
		FROM nodes
		WHERE id = ?
	`, id).Scan(
		&n.ID, &n.Name, &n.AgentSecretEnc, &n.ReportIntervalSec,
		&n.BillingResetDay, &n.BillingMode, &n.TrafficQuotaBytes,
		&pubEnabled, &pubAlias, &n.PublicRegion, &n.PublicSortOrder, &n.ProbeRevision, &n.CreatedTS,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeRecord{}, ErrNodeNotFound
	}
	if err != nil {
		return NodeRecord{}, err
	}
	n.PublicEnabled = pubEnabled != 0
	if pubAlias.Valid {
		alias := pubAlias.String
		n.PublicAlias = &alias
	}
	return n, nil
}

// DeleteNode removes a node and its cascaded telemetry records.
func (s *Store) DeleteNode(ctx context.Context, id string) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, id)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrNodeNotFound
		}
		return nil
	})
}

// ListNodesWithLatest returns all nodes with their online state, latest telemetry, and current billing cycle usage.
func (s *Store) ListNodesWithLatest(ctx context.Context, now time.Time) ([]NodeSummary, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT
			n.id, n.name, n.report_interval_sec, n.billing_reset_day, n.billing_mode,
			n.traffic_quota_bytes, n.public_enabled, COALESCE(n.public_alias, ''),
			n.public_region, n.public_sort_order, n.os_info, n.cpu_cores, n.mem_total_bytes, n.disk_total_bytes,
			n.probe_revision, n.last_seen_ts, n.created_ts,
			m.ts, m.cpu_avg_pct, m.cpu_max_pct, m.mem_avg_pct, m.mem_max_pct,
			m.disk_avg_pct, m.disk_max_pct, m.load1_avg, m.net_rx_rate, m.net_tx_rate, m.detail_json
		FROM nodes n
		LEFT JOIN metrics_raw m
			ON m.node_id = n.id
			AND m.ts = (SELECT MAX(ts) FROM metrics_raw WHERE node_id = n.id)
		ORDER BY n.created_ts ASC, n.name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	nowUnix := now.Unix()
	var out []NodeSummary
	for rows.Next() {
		var item NodeSummary
		var pubEnabled int
		var mTS sql.NullInt64
		var cpuAvg, cpuMax, memAvg, memMax, diskAvg, diskMax, load1, rxRate, txRate sql.NullFloat64
		var detailJSON sql.NullString

		if err := rows.Scan(
			&item.ID, &item.Name, &item.ReportIntervalSec, &item.BillingResetDay, &item.BillingMode,
			&item.TrafficQuotaBytes, &pubEnabled, &item.PublicAlias,
			&item.PublicRegion, &item.PublicSortOrder, &item.OSInfo, &item.CPUCores, &item.MemTotalBytes, &item.DiskTotalBytes,
			&item.ProbeRevision, &item.LastSeenTS, &item.CreatedTS,
			&mTS, &cpuAvg, &cpuMax, &memAvg, &memMax,
			&diskAvg, &diskMax, &load1, &rxRate, &txRate, &detailJSON,
		); err != nil {
			return nil, err
		}
		item.PublicEnabled = pubEnabled != 0
		staleAfter := int64(max(90, item.ReportIntervalSec*3))
		item.Online = item.LastSeenTS > 0 && (nowUnix-item.LastSeenTS) <= staleAfter

		if mTS.Valid {
			item.LatestMetric = &MetricPoint{
				NodeID:     item.ID,
				TS:         mTS.Int64,
				CPUAvgPct:  cpuAvg.Float64,
				CPUMaxPct:  cpuMax.Float64,
				MemAvgPct:  memAvg.Float64,
				MemMaxPct:  memMax.Float64,
				DiskAvgPct: diskAvg.Float64,
				DiskMaxPct: diskMax.Float64,
				Load1Avg:   load1.Float64,
				NetRxRate:  rxRate.Float64,
				NetTxRate:  txRate.Float64,
				Detail:     decodeMetricDetail(detailJSON.String),
			}
		}

		cycleStart := ComputeCycleStart(now, item.BillingResetDay)
		_ = s.readDB.QueryRowContext(ctx, `
			SELECT used_rx_bytes, used_tx_bytes
			FROM traffic_billing_cycles
			WHERE node_id = ? AND cycle_start_ts = ?
		`, item.ID, cycleStart).Scan(&item.UsedRxBytes, &item.UsedTxBytes)

		if item.TrafficQuotaBytes > 0 {
			used := EffectiveUsedBytes(item.UsedRxBytes, item.UsedTxBytes, item.BillingMode)
			pct := float64(used) / float64(item.TrafficQuotaBytes) * 100.0
			item.TrafficUsedPct = &pct
		}

		out = append(out, item)
	}
	return out, rows.Err()
}

// QueryNodeMetrics returns raw telemetry samples for nodeID within [fromTS, toTS].
func (s *Store) QueryNodeMetrics(ctx context.Context, nodeID string, fromTS, toTS int64) ([]MetricPoint, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT node_id, ts, cpu_avg_pct, cpu_max_pct, mem_avg_pct, mem_max_pct,
		       disk_avg_pct, disk_max_pct, load1_avg, net_rx_rate, net_tx_rate, detail_json
		FROM metrics_raw
		WHERE node_id = ? AND ts >= ? AND ts <= ?
		ORDER BY ts ASC
	`, nodeID, fromTS, toTS)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []MetricPoint
	for rows.Next() {
		var pt MetricPoint
		var detailJSON string
		if err := rows.Scan(
			&pt.NodeID, &pt.TS, &pt.CPUAvgPct, &pt.CPUMaxPct,
			&pt.MemAvgPct, &pt.MemMaxPct, &pt.DiskAvgPct, &pt.DiskMaxPct,
			&pt.Load1Avg, &pt.NetRxRate, &pt.NetTxRate, &detailJSON,
		); err != nil {
			return nil, err
		}
		pt.Detail = decodeMetricDetail(detailJSON)
		out = append(out, pt)
	}
	return out, rows.Err()
}

func decodeMetricDetail(raw string) *MetricDetail {
	if raw == "" || raw == "{}" {
		return nil
	}
	var d MetricDetail
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return nil
	}
	return &d
}

// GetPublicConfig reads the singleton public status configuration.
func (s *Store) GetPublicConfig(ctx context.Context) (PublicConfig, error) {
	var cfg PublicConfig
	var enabled int
	err := s.readDB.QueryRowContext(ctx, `
		SELECT enabled, site_title, announcement, theme
		FROM public_status_config WHERE id = 1
	`).Scan(&enabled, &cfg.SiteTitle, &cfg.Announcement, &cfg.Theme)
	if err != nil {
		return PublicConfig{}, err
	}
	cfg.Enabled = enabled != 0
	return cfg, nil
}

// UpdatePublicConfig updates the singleton public status configuration.
func (s *Store) UpdatePublicConfig(ctx context.Context, cfg PublicConfig) error {
	enabled := 0
	if cfg.Enabled {
		enabled = 1
	}
	if cfg.SiteTitle == "" {
		cfg.SiteTitle = "Pit-Viper Status"
	}
	if cfg.Theme == "" {
		cfg.Theme = "system"
	}
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE public_status_config
			SET enabled = ?, site_title = ?, announcement = ?, theme = ?
			WHERE id = 1
		`, enabled, cfg.SiteTitle, cfg.Announcement, cfg.Theme)
		return err
	})
}

// ListPublicNodes returns sanitized snapshots for nodes with public_enabled=1.
func (s *Store) ListPublicNodes(ctx context.Context, now time.Time) ([]PublicNodeSnapshot, error) {
	nodes, err := s.ListNodesWithLatest(ctx, now)
	if err != nil {
		return nil, err
	}
	publicProbes, _ := s.ListPublicProbesByNode(ctx)
	var out []PublicNodeSnapshot
	for _, n := range nodes {
		if !n.PublicEnabled {
			continue
		}
		alias := n.PublicAlias
		if alias == "" {
			alias = n.Name
		}
		snap := PublicNodeSnapshot{
			NodeID:         n.ID,
			Alias:          alias,
			Region:         n.PublicRegion,
			Online:         n.Online,
			TrafficUsedPct: n.TrafficUsedPct,
			Probes:         publicProbes[n.ID],
		}
		if n.LatestMetric != nil {
			cpu := n.LatestMetric.CPUAvgPct
			mem := n.LatestMetric.MemAvgPct
			disk := n.LatestMetric.DiskAvgPct
			snap.CPUPct = &cpu
			snap.MemPct = &mem
			snap.DiskPct = &disk
		}
		out = append(out, snap)
	}
	return out, nil
}
