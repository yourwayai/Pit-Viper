// Package collector implements strictly read-only host, container, disk, and network probe collectors.
package collector

import (
	"context"
	"time"
)

// HostSample represents a 1-second point-in-time host metric reading.
type HostSample struct {
	TS             time.Time
	CPUCores       int
	CPUPct         float64
	MemPct         float64
	MemUsedBytes   uint64
	MemTotalBytes  uint64
	DiskPct        float64
	DiskUsedBytes  uint64
	DiskTotalBytes uint64
	NetRxBytes     uint64
	NetTxBytes     uint64
	NetRxRate      float64
	NetTxRate      float64
	Load1          float64
}

// HostCollector samples read-only host metrics.
type HostCollector interface {
	Sample(ctx context.Context) (HostSample, error)
}
