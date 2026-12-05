package storage

import (
	"context"
	"database/sql"
	"time"
)

const (
	bucket15mSeconds = 15 * 60
	bucket1dSeconds  = 24 * 60 * 60
)

// DownsampleAndPrune rolls L0 raw metrics into L1 (15m) and L1 into L2 (1d) inside a single transaction,
// strictly aggregating before deleting expired detail rows.
func (s *Store) DownsampleAndPrune(
	ctx context.Context,
	now time.Time,
	rawRetention, l1Retention, l2Retention time.Duration,
) error {
	cutoffRaw := now.Add(-rawRetention).Unix()
	cutoff15m := now.Add(-l1Retention).Unix()
	cutoff1d := now.Add(-l2Retention).Unix()

	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO metrics_15m (
				node_id, bucket_ts, sample_count,
				cpu_avg_pct, cpu_max_pct, mem_avg_pct, mem_max_pct, disk_avg_pct, disk_max_pct
			)
			SELECT
				node_id,
				(ts / ?) * ?,
				COUNT(*),
				AVG(cpu_avg_pct),
				MAX(cpu_max_pct),
				AVG(mem_avg_pct),
				MAX(mem_max_pct),
				AVG(disk_avg_pct),
				MAX(disk_max_pct)
			FROM metrics_raw
			WHERE ts <= ?
			GROUP BY node_id, (ts / ?) * ?
			ON CONFLICT(node_id, bucket_ts) DO UPDATE SET
				cpu_avg_pct = ((metrics_15m.cpu_avg_pct * metrics_15m.sample_count) + (excluded.cpu_avg_pct * excluded.sample_count)) / (metrics_15m.sample_count + excluded.sample_count),
				cpu_max_pct = MAX(metrics_15m.cpu_max_pct, excluded.cpu_max_pct),
				mem_avg_pct = ((metrics_15m.mem_avg_pct * metrics_15m.sample_count) + (excluded.mem_avg_pct * excluded.sample_count)) / (metrics_15m.sample_count + excluded.sample_count),
				mem_max_pct = MAX(metrics_15m.mem_max_pct, excluded.mem_max_pct),
				disk_avg_pct = ((metrics_15m.disk_avg_pct * metrics_15m.sample_count) + (excluded.disk_avg_pct * excluded.sample_count)) / (metrics_15m.sample_count + excluded.sample_count),
				disk_max_pct = MAX(metrics_15m.disk_max_pct, excluded.disk_max_pct),
				sample_count = metrics_15m.sample_count + excluded.sample_count
		`, bucket15mSeconds, bucket15mSeconds, cutoffRaw, bucket15mSeconds, bucket15mSeconds); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM metrics_raw WHERE ts <= ?`, cutoffRaw); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO metrics_1d (
				node_id, bucket_ts, sample_count,
				cpu_avg_pct, cpu_max_pct, mem_avg_pct, mem_max_pct, disk_avg_pct, disk_max_pct
			)
			SELECT
				node_id,
				(bucket_ts / ?) * ?,
				SUM(sample_count),
				SUM(cpu_avg_pct * sample_count) / SUM(sample_count),
				MAX(cpu_max_pct),
				SUM(mem_avg_pct * sample_count) / SUM(sample_count),
				MAX(mem_max_pct),
				SUM(disk_avg_pct * sample_count) / SUM(sample_count),
				MAX(disk_max_pct)
			FROM metrics_15m
			WHERE bucket_ts <= ?
			GROUP BY node_id, (bucket_ts / ?) * ?
			ON CONFLICT(node_id, bucket_ts) DO UPDATE SET
				cpu_avg_pct = ((metrics_1d.cpu_avg_pct * metrics_1d.sample_count) + (excluded.cpu_avg_pct * excluded.sample_count)) / (metrics_1d.sample_count + excluded.sample_count),
				cpu_max_pct = MAX(metrics_1d.cpu_max_pct, excluded.cpu_max_pct),
				mem_avg_pct = ((metrics_1d.mem_avg_pct * metrics_1d.sample_count) + (excluded.mem_avg_pct * excluded.sample_count)) / (metrics_1d.sample_count + excluded.sample_count),
				mem_max_pct = MAX(metrics_1d.mem_max_pct, excluded.mem_max_pct),
				disk_avg_pct = ((metrics_1d.disk_avg_pct * metrics_1d.sample_count) + (excluded.disk_avg_pct * excluded.sample_count)) / (metrics_1d.sample_count + excluded.sample_count),
				disk_max_pct = MAX(metrics_1d.disk_max_pct, excluded.disk_max_pct),
				sample_count = metrics_1d.sample_count + excluded.sample_count
		`, bucket1dSeconds, bucket1dSeconds, cutoff15m, bucket1dSeconds, bucket1dSeconds); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM metrics_15m WHERE bucket_ts <= ?`, cutoff15m); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM metrics_1d WHERE bucket_ts <= ?`, cutoff1d); err != nil {
			return err
		}
		return nil
	})
}
