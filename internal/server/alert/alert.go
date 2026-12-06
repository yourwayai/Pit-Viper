// Package alert defines alert rule kinds, state machine evaluation, and notification dispatchers.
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
	MetricProbeDown       = "probe_down"
)

// Supported notification channel kinds.
const (
	ChannelWebhook  = "webhook"
	ChannelTelegram = "telegram"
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

// IsSupportedMetric checks whether metric is a recognized alert metric type.
func IsSupportedMetric(metric string) bool {
	switch metric {
	case MetricOffline, MetricCPU, MetricMem, MetricDisk, MetricTrafficQuotaPct, MetricSMARTUnhealthy, MetricTLSExpireDays, MetricProbeDown:
		return true
	default:
		return false
	}
}

// IsSupportedChannelKind checks whether kind is a supported notification channel.
func IsSupportedChannelKind(kind string) bool {
	switch kind {
	case ChannelWebhook, ChannelTelegram:
		return true
	default:
		return false
	}
}
