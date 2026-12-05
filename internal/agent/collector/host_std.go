//go:build !lite || !linux

package collector

import (
	"context"
	"time"
)

// StdHostCollector is the standard host metric collector placeholder.
type StdHostCollector struct{}

// NewHostCollector constructs the standard host metric collector.
func NewHostCollector() *StdHostCollector {
	return &StdHostCollector{}
}

// Sample returns a baseline host sample; full cross-platform metrics are added in M1.
func (c *StdHostCollector) Sample(ctx context.Context) (HostSample, error) {
	if err := ctx.Err(); err != nil {
		return HostSample{}, err
	}
	return HostSample{TS: time.Now()}, nil
}
