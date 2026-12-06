//go:build !linux

package collector

import (
	"context"
	"time"
)

// StdHostCollector is the non-Linux fallback host metric collector.
type StdHostCollector struct{}

// NewHostCollector constructs the fallback host collector for non-Linux development hosts.
func NewHostCollector() *StdHostCollector {
	return &StdHostCollector{}
}

// Sample returns a baseline host sample on non-Linux systems.
func (c *StdHostCollector) Sample(ctx context.Context) (HostSample, error) {
	if err := ctx.Err(); err != nil {
		return HostSample{}, err
	}
	return HostSample{TS: time.Now()}, nil
}
