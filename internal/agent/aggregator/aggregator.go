// Package aggregator computes avg and max host metric summaries over reporting windows.
package aggregator

import "github.com/yourwayai/Pit-Viper/internal/agent/collector"

// WindowSummary holds the aggregated avg and max metrics for a reporting interval.
type WindowSummary struct {
	SampleCount    int     `json:"sample_count"`
	CPUCores       int     `json:"cpu_cores"`
	CPUAvgPct      float64 `json:"cpu_avg_pct"`
	CPUMaxPct      float64 `json:"cpu_max_pct"`
	MemAvgPct      float64 `json:"mem_avg_pct"`
	MemMaxPct      float64 `json:"mem_max_pct"`
	MemTotalBytes  uint64  `json:"mem_total_bytes"`
	DiskAvgPct     float64 `json:"disk_avg_pct"`
	DiskMaxPct     float64 `json:"disk_max_pct"`
	DiskTotalBytes uint64  `json:"disk_total_bytes"`
	Load1Avg       float64 `json:"load1_avg"`
	Load1Max       float64 `json:"load1_max"`
	NetRxRate      float64 `json:"net_rx_rate"`
	NetTxRate      float64 `json:"net_tx_rate"`
	NetRxBytes     uint64  `json:"net_rx_bytes"`
	NetTxBytes     uint64  `json:"net_tx_bytes"`
}

// WindowAggregator accumulates 1-second samples into a reporting window summary.
type WindowAggregator struct {
	count          int
	cpuCores       int
	cpuSum         float64
	cpuMax         float64
	memSum         float64
	memMax         float64
	memTotalBytes  uint64
	diskSum        float64
	diskMax        float64
	diskTotalBytes uint64
	loadSum        float64
	loadMax        float64
	netRxRateSum   float64
	netTxRateSum   float64
	lastNetRx      uint64
	lastNetTx      uint64
}

// Add records one 1-second sample into the current window.
func (a *WindowAggregator) Add(s collector.HostSample) {
	a.count++
	if s.CPUCores > 0 {
		a.cpuCores = s.CPUCores
	}
	if s.MemTotalBytes > 0 {
		a.memTotalBytes = s.MemTotalBytes
	}
	if s.DiskTotalBytes > 0 {
		a.diskTotalBytes = s.DiskTotalBytes
	}
	a.cpuSum += s.CPUPct
	a.memSum += s.MemPct
	a.diskSum += s.DiskPct
	a.loadSum += s.Load1
	a.netRxRateSum += s.NetRxRate
	a.netTxRateSum += s.NetTxRate

	if a.count == 1 || s.CPUPct > a.cpuMax {
		a.cpuMax = s.CPUPct
	}
	if a.count == 1 || s.MemPct > a.memMax {
		a.memMax = s.MemPct
	}
	if a.count == 1 || s.DiskPct > a.diskMax {
		a.diskMax = s.DiskPct
	}
	if a.count == 1 || s.Load1 > a.loadMax {
		a.loadMax = s.Load1
	}

	a.lastNetRx = s.NetRxBytes
	a.lastNetTx = s.NetTxBytes
}

// Flush returns the aggregated window summary and resets internal state.
func (a *WindowAggregator) Flush() (WindowSummary, bool) {
	if a.count == 0 {
		return WindowSummary{}, false
	}
	n := float64(a.count)
	out := WindowSummary{
		SampleCount:    a.count,
		CPUCores:       a.cpuCores,
		CPUAvgPct:      a.cpuSum / n,
		CPUMaxPct:      a.cpuMax,
		MemAvgPct:      a.memSum / n,
		MemMaxPct:      a.memMax,
		MemTotalBytes:  a.memTotalBytes,
		DiskAvgPct:     a.diskSum / n,
		DiskMaxPct:     a.diskMax,
		DiskTotalBytes: a.diskTotalBytes,
		Load1Avg:       a.loadSum / n,
		Load1Max:       a.loadMax,
		NetRxRate:      a.netRxRateSum / n,
		NetTxRate:      a.netTxRateSum / n,
		NetRxBytes:     a.lastNetRx,
		NetTxBytes:     a.lastNetTx,
	}
	*a = WindowAggregator{}
	return out, true
}
