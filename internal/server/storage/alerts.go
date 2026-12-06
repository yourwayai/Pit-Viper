package storage

import (
	"context"
	"database/sql"
	"errors"
)

var (
	// ErrAlertChannelNotFound indicates the alert channel ID does not exist.
	ErrAlertChannelNotFound = errors.New("alert channel not found")
	// ErrAlertRuleNotFound indicates the alert rule ID does not exist.
	ErrAlertRuleNotFound = errors.New("alert rule not found")
)

// AlertChannelRecord represents a notification destination whose credentials are encrypted at rest.
type AlertChannelRecord struct {
	ID        string
	Name      string
	Kind      string
	ConfigEnc []byte
	Enabled   bool
	CreatedTS int64
}

// AlertRuleRecord represents an alert evaluation rule persisted in SQLite.
type AlertRuleRecord struct {
	ID          string  `json:"id"`
	NodeID      *string `json:"node_id,omitempty"`
	Metric      string  `json:"metric"`
	Threshold   float64 `json:"threshold"`
	DurationSec int     `json:"duration_sec"`
	CooldownSec int     `json:"cooldown_sec"`
	Enabled     bool    `json:"enabled"`
}

// AlertEventRecord represents a firing or resolved alert incident.
type AlertEventRecord struct {
	ID         string `json:"id"`
	RuleID     string `json:"rule_id"`
	NodeID     string `json:"node_id"`
	NodeName   string `json:"node_name,omitempty"`
	Metric     string `json:"metric,omitempty"`
	Status     string `json:"status"`
	Message    string `json:"message"`
	FiredTS    int64  `json:"fired_ts"`
	ResolvedTS int64  `json:"resolved_ts"`
}

// UpsertAlertChannel creates or updates an alert notification channel.
func (s *Store) UpsertAlertChannel(ctx context.Context, rec AlertChannelRecord) error {
	enabled := 0
	if rec.Enabled {
		enabled = 1
	}
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO alert_channels (id, name, kind, config_enc, enabled, created_ts)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				name = excluded.name,
				kind = excluded.kind,
				config_enc = excluded.config_enc,
				enabled = excluded.enabled
		`, rec.ID, rec.Name, rec.Kind, rec.ConfigEnc, enabled, rec.CreatedTS)
		return err
	})
}

// GetAlertChannel returns a single alert channel by ID.
func (s *Store) GetAlertChannel(ctx context.Context, id string) (AlertChannelRecord, error) {
	var rec AlertChannelRecord
	var enabled int
	err := s.readDB.QueryRowContext(ctx, `
		SELECT id, name, kind, config_enc, enabled, created_ts
		FROM alert_channels WHERE id = ?
	`, id).Scan(&rec.ID, &rec.Name, &rec.Kind, &rec.ConfigEnc, &enabled, &rec.CreatedTS)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertChannelRecord{}, ErrAlertChannelNotFound
	}
	if err != nil {
		return AlertChannelRecord{}, err
	}
	rec.Enabled = enabled != 0
	return rec, nil
}

// ListAlertChannels returns all configured alert channels.
func (s *Store) ListAlertChannels(ctx context.Context) ([]AlertChannelRecord, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, name, kind, config_enc, enabled, created_ts
		FROM alert_channels
		ORDER BY created_ts ASC, name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []AlertChannelRecord
	for rows.Next() {
		var rec AlertChannelRecord
		var enabled int
		if err := rows.Scan(&rec.ID, &rec.Name, &rec.Kind, &rec.ConfigEnc, &enabled, &rec.CreatedTS); err != nil {
			return nil, err
		}
		rec.Enabled = enabled != 0
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DeleteAlertChannel deletes an alert channel by ID.
func (s *Store) DeleteAlertChannel(ctx context.Context, id string) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM alert_channels WHERE id = ?`, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrAlertChannelNotFound
		}
		return nil
	})
}

// UpsertAlertRule creates or updates an alert evaluation rule.
func (s *Store) UpsertAlertRule(ctx context.Context, rec AlertRuleRecord) error {
	enabled := 0
	if rec.Enabled {
		enabled = 1
	}
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO alert_rules (id, node_id, metric, threshold, duration_sec, cooldown_sec, enabled)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				node_id = excluded.node_id,
				metric = excluded.metric,
				threshold = excluded.threshold,
				duration_sec = excluded.duration_sec,
				cooldown_sec = excluded.cooldown_sec,
				enabled = excluded.enabled
		`, rec.ID, rec.NodeID, rec.Metric, rec.Threshold, rec.DurationSec, rec.CooldownSec, enabled)
		return err
	})
}

// GetAlertRule fetches a single alert rule by ID.
func (s *Store) GetAlertRule(ctx context.Context, id string) (AlertRuleRecord, error) {
	var rec AlertRuleRecord
	var nodeID sql.NullString
	var enabled int
	err := s.readDB.QueryRowContext(ctx, `
		SELECT id, node_id, metric, threshold, duration_sec, cooldown_sec, enabled
		FROM alert_rules WHERE id = ?
	`, id).Scan(&rec.ID, &nodeID, &rec.Metric, &rec.Threshold, &rec.DurationSec, &rec.CooldownSec, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertRuleRecord{}, ErrAlertRuleNotFound
	}
	if err != nil {
		return AlertRuleRecord{}, err
	}
	if nodeID.Valid {
		v := nodeID.String
		rec.NodeID = &v
	}
	rec.Enabled = enabled != 0
	return rec, nil
}

// ListAlertRules returns all configured alert rules.
func (s *Store) ListAlertRules(ctx context.Context) ([]AlertRuleRecord, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, node_id, metric, threshold, duration_sec, cooldown_sec, enabled
		FROM alert_rules
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []AlertRuleRecord
	for rows.Next() {
		var rec AlertRuleRecord
		var nodeID sql.NullString
		var enabled int
		if err := rows.Scan(&rec.ID, &nodeID, &rec.Metric, &rec.Threshold, &rec.DurationSec, &rec.CooldownSec, &enabled); err != nil {
			return nil, err
		}
		if nodeID.Valid {
			v := nodeID.String
			rec.NodeID = &v
		}
		rec.Enabled = enabled != 0
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DeleteAlertRule removes an alert rule by ID.
func (s *Store) DeleteAlertRule(ctx context.Context, id string) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM alert_rules WHERE id = ?`, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrAlertRuleNotFound
		}
		return nil
	})
}

// ListFiringAlertEvents returns all currently open (firing) alert events.
func (s *Store) ListFiringAlertEvents(ctx context.Context) ([]AlertEventRecord, error) {
	return s.ListAlertEvents(ctx, "", "firing", 500)
}

// ListAlertEvents returns alert history filtered optionally by nodeID and status.
func (s *Store) ListAlertEvents(ctx context.Context, nodeID, status string, limit int) ([]AlertEventRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `
		SELECT e.id, e.rule_id, e.node_id, COALESCE(n.name, ''), COALESCE(r.metric, ''), e.status, e.message, e.fired_ts, e.resolved_ts
		FROM alert_events e
		LEFT JOIN nodes n ON n.id = e.node_id
		LEFT JOIN alert_rules r ON r.id = e.rule_id
		WHERE 1=1
	`
	var args []any
	if nodeID != "" {
		query += ` AND e.node_id = ?`
		args = append(args, nodeID)
	}
	if status != "" {
		query += ` AND e.status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY e.fired_ts DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []AlertEventRecord
	for rows.Next() {
		var ev AlertEventRecord
		if err := rows.Scan(
			&ev.ID, &ev.RuleID, &ev.NodeID, &ev.NodeName, &ev.Metric,
			&ev.Status, &ev.Message, &ev.FiredTS, &ev.ResolvedTS,
		); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// InsertAlertEvent persists a newly fired alert incident.
func (s *Store) InsertAlertEvent(ctx context.Context, ev AlertEventRecord) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO alert_events (id, rule_id, node_id, status, message, fired_ts, resolved_ts)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		`, ev.ID, ev.RuleID, ev.NodeID, ev.Status, ev.Message, ev.FiredTS, ev.ResolvedTS)
		return err
	})
}

// ResolveAlertEvents marks all open firing events for (ruleID, nodeID) as resolved.
func (s *Store) ResolveAlertEvents(ctx context.Context, ruleID, nodeID string, resolvedTS int64) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE alert_events
			SET status = 'resolved', resolved_ts = ?
			WHERE rule_id = ? AND node_id = ? AND status = 'firing'
		`, resolvedTS, ruleID, nodeID)
		return err
	})
}
