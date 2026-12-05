// Package alert defines alert rule kinds and evaluation state primitives.
package alert

// Supported alert rule metric types.
const (
	MetricOffline         = "offline"
	MetricCPU             = "cpu"
	MetricMem             = "mem"
	MetricDisk            = "disk"
	MetricTrafficQuotaPct = "traffic_quota_pct"
	MetricSMARTUnhealthy  = "smart_unhealthy"
	MetricTLSExpireDays   = "tls_expire_days"
)

// Rule defines a threshold and debounce/cooldown configuration.
type Rule struct {
	ID          string  `json:"id"`
	NodeID      string  `json:"node_id,omitempty"`
	Metric      string  `json:"metric"`
	Threshold   float64 `json:"threshold"`
	DurationSec int     `json:"duration_sec"`
	CooldownSec int     `json:"cooldown_sec"`
	Enabled     bool    `json:"enabled"`
}
