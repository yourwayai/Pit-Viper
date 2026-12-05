package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ComputeCycleStart returns the UTC Unix timestamp of the billing cycle containing now,
// clamping resetDay to [1, 28].
func ComputeCycleStart(now time.Time, resetDay int) int64 {
	if resetDay < 1 {
		resetDay = 1
	} else if resetDay > 28 {
		resetDay = 28
	}

	utc := now.UTC()
	year, month, day := utc.Date()
	if day < resetDay {
		prev := time.Date(year, month, 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0)
		year, month, _ = prev.Date()
	}
	return time.Date(year, month, resetDay, 0, 0, 0, 0, time.UTC).Unix()
}

// ApplyTrafficDelta accumulates monotonic rx/tx deltas while correcting counter resets on VPS reboot.
func ApplyTrafficDelta(prevUsedRx, prevUsedTx, lastRawRx, lastRawTx, newRawRx, newRawTx uint64) (uint64, uint64) {
	var deltaRx uint64
	if newRawRx >= lastRawRx {
		deltaRx = newRawRx - lastRawRx
	} else {
		// Counter reset to zero after node reboot; count post-boot traffic without regressing.
		deltaRx = newRawRx
	}

	var deltaTx uint64
	if newRawTx >= lastRawTx {
		deltaTx = newRawTx - lastRawTx
	} else {
		deltaTx = newRawTx
	}

	return prevUsedRx + deltaRx, prevUsedTx + deltaTx
}

// EffectiveUsedBytes calculates billable traffic bytes based on the node's billing mode.
func EffectiveUsedBytes(usedRx, usedTx uint64, mode string) uint64 {
	switch mode {
	case "upload", "outbound", "tx":
		return usedTx
	case "download", "inbound", "rx":
		return usedRx
	default:
		return usedRx + usedTx
	}
}

func recordTrafficInTx(ctx context.Context, tx *sql.Tx, nodeID string, ts int64, rawRx, rawTx uint64) error {
	var resetDay int
	err := tx.QueryRowContext(ctx, `SELECT billing_reset_day FROM nodes WHERE id = ?`, nodeID).Scan(&resetDay)
	if err != nil {
		return err
	}

	cycleStart := ComputeCycleStart(time.Unix(ts, 0), resetDay)

	var prevUsedRx, prevUsedTx, lastRawRx, lastRawTx uint64
	err = tx.QueryRowContext(ctx, `
		SELECT used_rx_bytes, used_tx_bytes, last_raw_rx, last_raw_tx
		FROM traffic_billing_cycles
		WHERE node_id = ? AND cycle_start_ts = ?
	`, nodeID, cycleStart).Scan(&prevUsedRx, &prevUsedTx, &lastRawRx, &lastRawTx)

	if errors.Is(err, sql.ErrNoRows) {
		// First report in this billing cycle sets the baseline raw counter without inflating usage.
		_, err = tx.ExecContext(ctx, `
			INSERT INTO traffic_billing_cycles (
				node_id, cycle_start_ts, used_rx_bytes, used_tx_bytes, last_raw_rx, last_raw_tx
			) VALUES (?, ?, 0, 0, ?, ?)
		`, nodeID, cycleStart, rawRx, rawTx)
		return err
	}
	if err != nil {
		return err
	}

	usedRx, usedTx := ApplyTrafficDelta(prevUsedRx, prevUsedTx, lastRawRx, lastRawTx, rawRx, rawTx)
	_, err = tx.ExecContext(ctx, `
		UPDATE traffic_billing_cycles
		SET used_rx_bytes = ?, used_tx_bytes = ?, last_raw_rx = ?, last_raw_tx = ?
		WHERE node_id = ? AND cycle_start_ts = ?
	`, usedRx, usedTx, rawRx, rawTx, nodeID, cycleStart)
	return err
}
