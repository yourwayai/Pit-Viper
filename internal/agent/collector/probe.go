//go:build !lite

package collector

import (
	"context"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

// ProbeResult captures the outcome of a single read-only ICMP/TCP/HTTP/TLS check.
type ProbeResult struct {
	ProbeID       string `json:"probe_id"`
	OK            bool   `json:"ok"`
	LatencyMS     int64  `json:"latency_ms"`
	TLSExpireDays *int   `json:"tls_expire_days,omitempty"`
}

// ProbeRunner executes read-only probes constrained to protocol.MaxProbesPerNode.
type ProbeRunner interface {
	Run(ctx context.Context, target protocol.ProbeTarget) (ProbeResult, error)
}
