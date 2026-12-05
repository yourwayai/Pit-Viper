//go:build !lite

package collector

import "context"

// SMARTFallbackCollector is the sole allowlisted unit for invoking a fixed smartctl binary path
// when native ioctl queries are unavailable on standard non-lite agents.
type SMARTFallbackCollector struct{}

// CheckAll returns no disks in the M0 skeleton; M2 wires read-only standby-safe checks.
func (c *SMARTFallbackCollector) CheckAll(ctx context.Context) ([]DiskHealth, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}
