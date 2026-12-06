//go:build !lite

package protocol

import (
	"encoding/json"
	"fmt"
	"time"
)

// Envelope wraps all uplink and downlink JSON frames.
type Envelope struct {
	Version int             `json:"v"`
	Type    string          `json:"type"`
	TS      int64           `json:"ts"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// MetricReportPayload is the aggregated host telemetry report sent by agents.
type MetricReportPayload struct {
	TS              int64     `json:"ts"`
	SampleCount     int       `json:"sample_count"`
	OSInfo          string    `json:"os_info,omitempty"`
	CPUCores        int       `json:"cpu_cores,omitempty"`
	CPUAvgPct       float64   `json:"cpu_avg_pct"`
	CPUMaxPct       float64   `json:"cpu_max_pct"`
	CPUUserPct      float64   `json:"cpu_user_pct,omitempty"`
	CPUSysPct       float64   `json:"cpu_sys_pct,omitempty"`
	CPUIOWaitPct    float64   `json:"cpu_iowait_pct,omitempty"`
	CPUStealPct     float64   `json:"cpu_steal_pct,omitempty"`
	CoreCPUPcts     []float64 `json:"core_cpu_pcts,omitempty"`
	MemAvgPct       float64   `json:"mem_avg_pct"`
	MemMaxPct       float64   `json:"mem_max_pct"`
	MemCachedBytes  uint64    `json:"mem_cached_bytes,omitempty"`
	MemBuffersBytes uint64    `json:"mem_buffers_bytes,omitempty"`
	MemTotalBytes   uint64    `json:"mem_total_bytes,omitempty"`
	SwapUsedBytes   uint64    `json:"swap_used_bytes,omitempty"`
	SwapTotalBytes  uint64    `json:"swap_total_bytes,omitempty"`
	DiskAvgPct      float64   `json:"disk_avg_pct"`
	DiskMaxPct      float64   `json:"disk_max_pct"`
	DiskTotalBytes  uint64    `json:"disk_total_bytes,omitempty"`
	DiskReadRate    float64   `json:"disk_read_rate,omitempty"`
	DiskWriteRate   float64   `json:"disk_write_rate,omitempty"`
	Load1Avg        float64   `json:"load1_avg"`
	Load1Max        float64   `json:"load1_max"`
	Load5           float64   `json:"load5,omitempty"`
	Load15          float64   `json:"load15,omitempty"`
	TasksRunning    int       `json:"tasks_running,omitempty"`
	TasksTotal      int       `json:"tasks_total,omitempty"`
	UptimeSec       uint64    `json:"uptime_sec,omitempty"`
	TempC           float64   `json:"temp_c,omitempty"`
	NetRxRate       float64   `json:"net_rx_rate"`
	NetTxRate       float64   `json:"net_tx_rate"`
	RawRxBytes      uint64    `json:"raw_rx_bytes"`
	RawTxBytes      uint64    `json:"raw_tx_bytes"`
}

// DownlinkCommand represents a validated read-only server-to-agent instruction.
type DownlinkCommand struct {
	Version int             `json:"v"`
	Type    string          `json:"type"`
	TS      int64           `json:"ts"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// FallbackReportResponse is returned by POST /agent/report.
type FallbackReportResponse struct {
	Accepted bool              `json:"accepted"`
	Commands []DownlinkCommand `json:"commands,omitempty"`
}

// SetStreamPayload toggles the ephemeral 1-second live telemetry stream.
type SetStreamPayload struct {
	Enabled    bool `json:"enabled"`
	IntervalMS int  `json:"interval_ms"`
	TTLSec     int  `json:"ttl_sec"`
}

// Clamp enforces agent-side safety limits on stream frequency and lease TTL.
func (p *SetStreamPayload) Clamp() {
	if p.IntervalMS < MinStreamIntervalMS {
		p.IntervalMS = MinStreamIntervalMS
	}
	if p.TTLSec <= 0 {
		p.TTLSec = 60
	}
	if p.TTLSec > MaxStreamTTLSec {
		p.TTLSec = MaxStreamTTLSec
	}
}

// ProbeTarget defines a single read-only ICMP/TCP/HTTP probe task.
type ProbeTarget struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Target      string `json:"target"`
	IntervalSec int    `json:"interval_sec"`
	TimeoutMS   int    `json:"timeout_ms"`
}

// UpdateProbesPayload delivers the node's probe whitelist from the server.
type UpdateProbesPayload struct {
	Revision int64         `json:"revision"`
	Probes   []ProbeTarget `json:"probes"`
}

// ValidateAndClamp verifies probe bounds and clamps intervals to safe limits.
func (p *UpdateProbesPayload) ValidateAndClamp() error {
	if len(p.Probes) > MaxProbesPerNode {
		return fmt.Errorf("%w: probe count %d exceeds limit %d", ErrInvalidProbeConfig, len(p.Probes), MaxProbesPerNode)
	}
	for i := range p.Probes {
		switch p.Probes[i].Kind {
		case "icmp", "tcp", "http", "https":
		default:
			return fmt.Errorf("%w: unsupported kind %q", ErrInvalidProbeConfig, p.Probes[i].Kind)
		}
		if p.Probes[i].Target == "" {
			return fmt.Errorf("%w: empty probe target", ErrInvalidProbeConfig)
		}
		if p.Probes[i].IntervalSec < MinProbeIntervalSec {
			p.Probes[i].IntervalSec = MinProbeIntervalSec
		}
		if p.Probes[i].TimeoutMS <= 0 {
			p.Probes[i].TimeoutMS = 5000
		}
	}
	return nil
}

// NewDownlinkCommand validates the downlink command type against the read-only whitelist.
func NewDownlinkCommand(cmdType string, payload any, now time.Time) (DownlinkCommand, error) {
	if !IsAllowedDownlinkCommand(cmdType) {
		return DownlinkCommand{}, fmt.Errorf("%w: %q", ErrDisallowedCommand, cmdType)
	}
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return DownlinkCommand{}, err
		}
		raw = b
	}
	return DownlinkCommand{
		Version: ProtocolVersion,
		Type:    cmdType,
		TS:      now.Unix(),
		Payload: raw,
	}, nil
}
