package protocol

import "fmt"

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

// ProbeResultItem represents a single probe execution measurement reported by an agent.
type ProbeResultItem struct {
	ProbeID       string `json:"probe_id"`
	TS            int64  `json:"ts"`
	OK            bool   `json:"ok"`
	LatencyMS     int64  `json:"latency_ms"`
	TLSExpireDays *int   `json:"tls_expire_days,omitempty"`
}

// ProbeResultBatchPayload wraps one or more probe measurements in a single envelope.
type ProbeResultBatchPayload struct {
	Results []ProbeResultItem `json:"results"`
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
		if p.Probes[i].TimeoutMS > 30000 {
			p.Probes[i].TimeoutMS = 30000
		}
	}
	return nil
}
