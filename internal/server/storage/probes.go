package storage

import (
	"context"
	"database/sql"
	"errors"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

var (
	// ErrProbeNotFound indicates the requested probe ID does not exist.
	ErrProbeNotFound = errors.New("probe not found")
	// ErrProbeLimitExceeded indicates the node already reached protocol.MaxProbesPerNode.
	ErrProbeLimitExceeded = errors.New("probe limit per node exceeded")
)

// ProbeRecord describes a configured network/TLS probe target persisted in SQLite.
type ProbeRecord struct {
	ID          string `json:"id"`
	NodeID      string `json:"node_id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Target      string `json:"target"`
	IntervalSec int    `json:"interval_sec"`
	TimeoutMS   int    `json:"timeout_ms"`
	Revision    int64  `json:"revision"`
}

// ProbeSummary combines ProbeRecord with its latest observed execution result.
type ProbeSummary struct {
	ProbeRecord
	LatestTS            *int64 `json:"latest_ts,omitempty"`
	LatestOK            *bool  `json:"latest_ok,omitempty"`
	LatestLatencyMS     *int64 `json:"latest_latency_ms,omitempty"`
	LatestTLSExpireDays *int   `json:"latest_tls_expire_days,omitempty"`
}

// ProbeResultRecord stores a single probe measurement sample.
type ProbeResultRecord struct {
	ProbeID       string `json:"probe_id"`
	TS            int64  `json:"ts"`
	OK            bool   `json:"ok"`
	LatencyMS     int64  `json:"latency_ms"`
	TLSExpireDays *int   `json:"tls_expire_days,omitempty"`
}

func clampProbeFields(rec *ProbeRecord) {
	if rec.IntervalSec < protocol.MinProbeIntervalSec {
		rec.IntervalSec = protocol.MinProbeIntervalSec
	}
	if rec.TimeoutMS <= 0 {
		rec.TimeoutMS = 5000
	}
	if rec.TimeoutMS > 30000 {
		rec.TimeoutMS = 30000
	}
}

// CreateProbe inserts a new probe for a node, enforcing the 32-probe cap and bumping probe_revision.
func (s *Store) CreateProbe(ctx context.Context, rec ProbeRecord) (ProbeRecord, error) {
	clampProbeFields(&rec)

	err := s.execWriteTask(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM nodes WHERE id = ?`, rec.NodeID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNodeNotFound
			}
			return err
		}

		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM probes WHERE node_id = ?`, rec.NodeID).Scan(&count); err != nil {
			return err
		}
		if count >= protocol.MaxProbesPerNode {
			return ErrProbeLimitExceeded
		}

		var newRev int64
		if err := tx.QueryRowContext(ctx, `
			UPDATE nodes SET probe_revision = probe_revision + 1
			WHERE id = ?
			RETURNING probe_revision
		`, rec.NodeID).Scan(&newRev); err != nil {
			return err
		}
		rec.Revision = newRev

		_, err := tx.ExecContext(ctx, `
			INSERT INTO probes (id, node_id, name, kind, target, interval_sec, timeout_ms, revision)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		`, rec.ID, rec.NodeID, rec.Name, rec.Kind, rec.Target, rec.IntervalSec, rec.TimeoutMS, rec.Revision)
		return err
	})
	return rec, err
}

// UpdateProbe modifies an existing probe and bumps its node's probe_revision.
func (s *Store) UpdateProbe(ctx context.Context, rec ProbeRecord) (ProbeRecord, error) {
	clampProbeFields(&rec)

	err := s.execWriteTask(ctx, func(tx *sql.Tx) error {
		var existingNodeID string
		if err := tx.QueryRowContext(ctx, `SELECT node_id FROM probes WHERE id = ?`, rec.ID).Scan(&existingNodeID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrProbeNotFound
			}
			return err
		}
		rec.NodeID = existingNodeID

		var newRev int64
		if err := tx.QueryRowContext(ctx, `
			UPDATE nodes SET probe_revision = probe_revision + 1
			WHERE id = ?
			RETURNING probe_revision
		`, rec.NodeID).Scan(&newRev); err != nil {
			return err
		}
		rec.Revision = newRev

		_, err := tx.ExecContext(ctx, `
			UPDATE probes
			SET name = ?, kind = ?, target = ?, interval_sec = ?, timeout_ms = ?, revision = ?
			WHERE id = ?
		`, rec.Name, rec.Kind, rec.Target, rec.IntervalSec, rec.TimeoutMS, rec.Revision, rec.ID)
		return err
	})
	return rec, err
}

// DeleteProbe removes a probe and bumps its node's probe_revision so the agent drops it.
func (s *Store) DeleteProbe(ctx context.Context, id string) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		var nodeID string
		if err := tx.QueryRowContext(ctx, `SELECT node_id FROM probes WHERE id = ?`, id).Scan(&nodeID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrProbeNotFound
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM probes WHERE id = ?`, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE nodes SET probe_revision = probe_revision + 1 WHERE id = ?`, nodeID)
		return err
	})
}

// GetProbeByID fetches a single probe configuration by ID.
func (s *Store) GetProbeByID(ctx context.Context, id string) (ProbeRecord, error) {
	var rec ProbeRecord
	err := s.readDB.QueryRowContext(ctx, `
		SELECT id, node_id, name, kind, target, interval_sec, timeout_ms, revision
		FROM probes WHERE id = ?
	`, id).Scan(&rec.ID, &rec.NodeID, &rec.Name, &rec.Kind, &rec.Target, &rec.IntervalSec, &rec.TimeoutMS, &rec.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return ProbeRecord{}, ErrProbeNotFound
	}
	return rec, err
}

// ListProbes returns configured probes (optionally filtered by nodeID) joined with their latest result.
func (s *Store) ListProbes(ctx context.Context, nodeID string) ([]ProbeSummary, error) {
	query := `
		SELECT
			p.id, p.node_id, p.name, p.kind, p.target, p.interval_sec, p.timeout_ms, p.revision,
			r.ts, r.ok, r.latency_ms, r.tls_expire_days
		FROM probes p
		LEFT JOIN probe_results_raw r
			ON r.probe_id = p.id
			AND r.ts = (SELECT MAX(ts) FROM probe_results_raw WHERE probe_id = p.id)
	`
	var args []any
	if nodeID != "" {
		query += ` WHERE p.node_id = ?`
		args = append(args, nodeID)
	}
	query += ` ORDER BY p.node_id ASC, p.name ASC, p.id ASC`

	rows, err := s.readDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []ProbeSummary
	for rows.Next() {
		var item ProbeSummary
		var rTS, rOK, rLat, rTLS sql.NullInt64
		if err := rows.Scan(
			&item.ID, &item.NodeID, &item.Name, &item.Kind, &item.Target, &item.IntervalSec, &item.TimeoutMS, &item.Revision,
			&rTS, &rOK, &rLat, &rTLS,
		); err != nil {
			return nil, err
		}
		if rTS.Valid {
			ts := rTS.Int64
			ok := rOK.Int64 != 0
			lat := rLat.Int64
			item.LatestTS = &ts
			item.LatestOK = &ok
			item.LatestLatencyMS = &lat
			if rTLS.Valid {
				days := int(rTLS.Int64)
				item.LatestTLSExpireDays = &days
			}
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetNodeProbeTargets returns the node's current probe revision and read-only probe targets for downlink sync.
func (s *Store) GetNodeProbeTargets(ctx context.Context, nodeID string) (int64, []protocol.ProbeTarget, error) {
	var rev int64
	if err := s.readDB.QueryRowContext(ctx, `SELECT probe_revision FROM nodes WHERE id = ?`, nodeID).Scan(&rev); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil, ErrNodeNotFound
		}
		return 0, nil, err
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, kind, target, interval_sec, timeout_ms
		FROM probes WHERE node_id = ?
		ORDER BY id ASC
		LIMIT ?
	`, nodeID, protocol.MaxProbesPerNode)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = rows.Close() }()

	targets := make([]protocol.ProbeTarget, 0)
	for rows.Next() {
		var t protocol.ProbeTarget
		if err := rows.Scan(&t.ID, &t.Kind, &t.Target, &t.IntervalSec, &t.TimeoutMS); err != nil {
			return 0, nil, err
		}
		targets = append(targets, t)
	}
	return rev, targets, rows.Err()
}

// RecordProbeResults persists probe results whose probe_id belongs to nodeID.
func (s *Store) RecordProbeResults(ctx context.Context, nodeID string, results []ProbeResultRecord) error {
	if len(results) == 0 {
		return nil
	}
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM probes WHERE node_id = ?`, nodeID)
		if err != nil {
			return err
		}
		allowed := make(map[string]bool)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			allowed[id] = true
		}
		if err := rows.Close(); err != nil {
			return err
		}

		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO probe_results_raw (probe_id, ts, ok, latency_ms, tls_expire_days)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(probe_id, ts) DO UPDATE SET
				ok = excluded.ok,
				latency_ms = excluded.latency_ms,
				tls_expire_days = excluded.tls_expire_days
		`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()

		for _, r := range results {
			if !allowed[r.ProbeID] {
				continue
			}
			okInt := 0
			if r.OK {
				okInt = 1
			}
			var tlsArg any
			if r.TLSExpireDays != nil {
				tlsArg = *r.TLSExpireDays
			}
			if _, err := stmt.ExecContext(ctx, r.ProbeID, r.TS, okInt, r.LatencyMS, tlsArg); err != nil {
				return err
			}
		}
		return nil
	})
}

// QueryProbeResults returns probe measurements for probeID within [fromTS, toTS].
func (s *Store) QueryProbeResults(ctx context.Context, probeID string, fromTS, toTS int64) ([]ProbeResultRecord, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT probe_id, ts, ok, latency_ms, tls_expire_days
		FROM probe_results_raw
		WHERE probe_id = ? AND ts >= ? AND ts <= ?
		ORDER BY ts ASC
	`, probeID, fromTS, toTS)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []ProbeResultRecord
	for rows.Next() {
		var r ProbeResultRecord
		var okInt int
		var tlsVal sql.NullInt64
		if err := rows.Scan(&r.ProbeID, &r.TS, &okInt, &r.LatencyMS, &tlsVal); err != nil {
			return nil, err
		}
		r.OK = okInt != 0
		if tlsVal.Valid {
			d := int(tlsVal.Int64)
			r.TLSExpireDays = &d
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListPublicProbesByNode returns sanitized probe summaries grouped by node_id for public nodes only.
func (s *Store) ListPublicProbesByNode(ctx context.Context) (map[string][]PublicProbeSnapshot, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT p.node_id, p.name, r.ok, r.latency_ms
		FROM probes p
		INNER JOIN nodes n ON n.id = p.node_id AND n.public_enabled = 1
		INNER JOIN probe_results_raw r
			ON r.probe_id = p.id
			AND r.ts = (SELECT MAX(ts) FROM probe_results_raw WHERE probe_id = p.id)
		ORDER BY p.name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string][]PublicProbeSnapshot)
	for rows.Next() {
		var nodeID, name string
		var okInt int
		var lat int64
		if err := rows.Scan(&nodeID, &name, &okInt, &lat); err != nil {
			return nil, err
		}
		out[nodeID] = append(out[nodeID], PublicProbeSnapshot{
			Name:      name,
			OK:        okInt != 0,
			LatencyMS: lat,
		})
	}
	return out, rows.Err()
}

// PruneOldProbeResults removes raw probe measurements older than cutoffTS.
func (s *Store) PruneOldProbeResults(ctx context.Context, cutoffTS int64) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM probe_results_raw WHERE ts <= ?`, cutoffTS)
		return err
	})
}
