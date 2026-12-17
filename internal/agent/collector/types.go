// Package collector implements strictly read-only host, container, disk, and network probe collectors.
package collector

import (
	"context"
	"time"
)

// HostSample represents a 1-second point-in-time host metric reading.
type HostSample struct {
	TS              time.Time
	OSInfo          string
	CPUCores        int
	CPUPct          float64
	CPUUserPct      float64
	CPUSysPct       float64
	CPUIOWaitPct    float64
	CPUStealPct     float64
	CoreCPUPcts     []float64
	MemPct          float64
	MemUsedBytes    uint64
	MemCachedBytes  uint64
	MemBuffersBytes uint64
	MemTotalBytes   uint64
	SwapUsedBytes   uint64
	SwapTotalBytes  uint64
	DiskPct         float64
	DiskUsedBytes   uint64
	DiskTotalBytes  uint64
	DiskReadBytes   uint64
	DiskWriteBytes  uint64
	DiskReadRate    float64
	DiskWriteRate   float64
	NetRxBytes      uint64
	NetTxBytes      uint64
	NetRxRate       float64
	NetTxRate       float64
	Load1           float64
	Load5           float64
	Load15          float64
	TasksRunning    int
	TasksTotal      int
	UptimeSec       uint64
	TempC           float64
}

// HostCollector samples read-only host metrics.
type HostCollector interface {
	Sample(ctx context.Context) (HostSample, error)
}
