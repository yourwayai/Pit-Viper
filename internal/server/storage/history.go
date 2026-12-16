package storage

import (
	"context"
	"fmt"
)

const (
	HistoryAuto = "auto"
	HistoryL0   = "l0"
	HistoryL1   = "l1"
	HistoryL2   = "l2"
)

// QueryNodeMetricsSpan reads one retention tier or routes a window across L0/L1/L2.
// Auto partitions by the documented retention cutoffs, returning raw recent points
// and progressively coarser history without gaps or overlapping buckets.
func (s *Store) QueryNodeMetricsSpan(ctx context.Context, nodeID string, fromTS, toTS, nowTS int64, span string) ([]MetricPoint, error) {
	const cols = `node_id,ts,cpu_avg_pct,cpu_max_pct,mem_avg_pct,mem_max_pct,disk_avg_pct,disk_max_pct,load1_avg,net_rx_rate,net_tx_rate,detail_json`
	query := `SELECT ` + cols + ` FROM metrics_raw WHERE node_id=? AND ts>=? AND ts<=? ORDER BY ts ASC`
	args := []any{nodeID, fromTS, toTS}
	switch span {
	case "", HistoryAuto:
		rawCut := nowTS - 48*60*60
		l1Cut := nowTS - 30*24*60*60
		l2Cut := nowTS - 365*24*60*60
		query = `SELECT ` + cols + ` FROM metrics_raw WHERE node_id=? AND ts>=? AND ts<=? AND ts>? UNION ALL SELECT node_id,bucket_ts,cpu_avg_pct,cpu_max_pct,mem_avg_pct,mem_max_pct,disk_avg_pct,disk_max_pct,0,0,0,'{}' FROM metrics_15m WHERE node_id=? AND bucket_ts>=? AND bucket_ts<=? AND bucket_ts<=? AND bucket_ts>? UNION ALL SELECT node_id,bucket_ts,cpu_avg_pct,cpu_max_pct,mem_avg_pct,mem_max_pct,disk_avg_pct,disk_max_pct,0,0,0,'{}' FROM metrics_1d WHERE node_id=? AND bucket_ts>=? AND bucket_ts<=? AND bucket_ts<=? AND bucket_ts>=? ORDER BY ts ASC`
		args = []any{nodeID, fromTS, toTS, rawCut, nodeID, fromTS, toTS, rawCut, l1Cut, nodeID, fromTS, toTS, l1Cut, l2Cut}
	case HistoryL0:
	case HistoryL1:
		query = `SELECT node_id,bucket_ts,cpu_avg_pct,cpu_max_pct,mem_avg_pct,mem_max_pct,disk_avg_pct,disk_max_pct,0,0,0,'{}' FROM metrics_15m WHERE node_id=? AND bucket_ts>=? AND bucket_ts<=? ORDER BY bucket_ts ASC`
	case HistoryL2:
		query = `SELECT node_id,bucket_ts,cpu_avg_pct,cpu_max_pct,mem_avg_pct,mem_max_pct,disk_avg_pct,disk_max_pct,0,0,0,'{}' FROM metrics_1d WHERE node_id=? AND bucket_ts>=? AND bucket_ts<=? ORDER BY bucket_ts ASC`
	default:
		return nil, fmt.Errorf("invalid history span %q", span)
	}
	rows, err := s.readDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []MetricPoint{}
	for rows.Next() {
		var p MetricPoint
		var detail string
		if err = rows.Scan(&p.NodeID, &p.TS, &p.CPUAvgPct, &p.CPUMaxPct, &p.MemAvgPct, &p.MemMaxPct, &p.DiskAvgPct, &p.DiskMaxPct, &p.Load1Avg, &p.NetRxRate, &p.NetTxRate, &detail); err != nil {
			return nil, err
		}
		p.Detail = decodeMetricDetail(detail)
		out = append(out, p)
	}
	return out, rows.Err()
}
