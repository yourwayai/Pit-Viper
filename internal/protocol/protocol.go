// Package protocol defines the read-only wire protocol, clamping rules, and HMAC authentication shared by server and agents.
package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	// ProtocolVersion is the current wire envelope version.
	ProtocolVersion = 1

	// MaxAgentPayloadBytes caps single agent request payloads at 1 MiB.
	MaxAgentPayloadBytes = 1 << 20

	// MinStreamIntervalMS enforces the minimum 1-second interval for ephemeral live streams.
	MinStreamIntervalMS = 1000

	// MaxStreamTTLSec caps ephemeral live stream duration per lease at 120 seconds.
	MaxStreamTTLSec = 120

	// MaxProbesPerNode caps active network probes per node.
	MaxProbesPerNode = 32

	// MinProbeIntervalSec enforces the minimum probe execution interval.
	MinProbeIntervalSec = 15
)

// Uplink message types sent from agent to server.
const (
	MsgHello        = "hello"
	MsgMetricReport = "metric_report"
	MsgProbeResult  = "probe_result"
	MsgPong         = "pong"
)

// Downlink message types allowed from server to agent (strict read-only whitelist).
const (
	CmdPing         = "ping"
	CmdSetStream    = "set_stream"
	CmdUpdateProbes = "update_probes"
)

var (
	// ErrDisallowedCommand indicates an unknown or non-read-only downlink command type.
	ErrDisallowedCommand = errors.New("disallowed downlink command type")
	// ErrInvalidProbeConfig indicates a probe configuration violated safety bounds.
	ErrInvalidProbeConfig = errors.New("invalid probe configuration")
)

// Envelope wraps all uplink and downlink JSON frames.
type Envelope struct {
	Version int             `json:"v"`
	Type    string          `json:"type"`
	TS      int64           `json:"ts"`
	Payload json.RawMessage `json:"payload,omitempty"`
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

// IsAllowedDownlinkCommand returns true only for the three hardcoded read-only downlink types.
func IsAllowedDownlinkCommand(cmdType string) bool {
	switch cmdType {
	case CmdPing, CmdSetStream, CmdUpdateProbes:
		return true
	default:
		return false
	}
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
