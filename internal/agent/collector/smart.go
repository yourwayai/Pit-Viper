//go:build !lite

package collector

import "context"

// DiskHealth represents a read-only S.M.A.R.T. health snapshot for a block device.
type DiskHealth struct {
	Device         string `json:"device"`
	Model          string `json:"model"`
	Healthy        bool   `json:"healthy"`
	TemperatureC   int    `json:"temperature_c"`
	PowerOnHours   uint64 `json:"power_on_hours"`
	WearLevelPct   int    `json:"wear_level_pct"`
	StandbySkipped bool   `json:"standby_skipped"`
}

// SMARTCollector collects low-frequency read-only S.M.A.R.T. metrics without waking standby disks.
type SMARTCollector interface {
	CheckAll(ctx context.Context) ([]DiskHealth, error)
}
