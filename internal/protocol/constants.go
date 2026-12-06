// Package protocol defines the read-only wire protocol, clamping rules, and HMAC authentication shared by server and agents.
package protocol

import "errors"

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

	// AgentReportPath is the fallback/lite HTTP report endpoint path.
	AgentReportPath = "/agent/report"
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

// IsAllowedDownlinkCommand returns true only for the three hardcoded read-only downlink types.
func IsAllowedDownlinkCommand(cmdType string) bool {
	switch cmdType {
	case CmdPing, CmdSetStream, CmdUpdateProbes:
		return true
	default:
		return false
	}
}
