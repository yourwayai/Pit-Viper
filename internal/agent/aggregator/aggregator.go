// Package aggregator computes avg and max host metric summaries over reporting windows.
package aggregator

import "github.com/yourwayai/Pit-Viper/internal/agent/collector"

// WindowSummary holds the aggregated avg and max metrics for a reporting interval.
type WindowSummary struct {
	SampleCount     int       `json:"sample_count"`
	OSInfo          string    `json:"os_info,omitempty"`
	CPUCores        int       `json:"cpu_cores"`
	CPUAvgPct       float64   `json:"cpu_avg_pct"`
	CPUMaxPct       float64   `json:"cpu_max_pct"`
	CPUUserPct      float64   `json:"cpu_user_pct"`
	CPUSysPct       float64   `json:"cpu_sys_pct"`
	CPUIOWaitPct    float64   `json:"cpu_iowait_pct"`
	CPUStealPct     float64   `json:"cpu_steal_pct"`
	CoreCPUPcts     []float64 `json:"core_cpu_pcts,omitempty"`
	MemAvgPct       float64   `json:"mem_avg_pct"`
	MemMaxPct       float64   `json:"mem_max_pct"`
	MemCachedBytes  uint64    `json:"mem_cached_bytes"`
	MemBuffersBytes uint64    `json:"mem_buffers_bytes"`
	MemTotalBytes   uint64    `json:"mem_total_bytes"`
	SwapUsedBytes   uint64    `json:"swap_used_bytes"`
	SwapTotalBytes  uint64    `json:"swap_total_bytes"`
	DiskAvgPct      float64   `json:"disk_avg_pct"`
	DiskMaxPct      float64   `json:"disk_max_pct"`
	DiskTotalBytes  uint64    `json:"disk_total_bytes"`
	DiskReadRate    float64   `json:"disk_read_rate"`
	DiskWriteRate   float64   `json:"disk_write_rate"`
	Load1Avg        float64   `json:"load1_avg"`
	Load1Max        float64   `json:"load1_max"`
	Load5           float64   `json:"load5"`
	Load15          float64   `json:"load15"`
	TasksRunning    int       `json:"tasks_running"`
	TasksTotal      int       `json:"tasks_total"`
	UptimeSec       uint64    `json:"uptime_sec"`
	TempC           float64   `json:"temp_c,omitempty"`
	NetRxRate       float64   `json:"net_rx_rate"`
	NetTxRate       float64   `json:"net_tx_rate"`
	NetRxBytes      uint64    `json:"net_rx_bytes"`
	NetTxBytes      uint64    `json:"net_tx_bytes"`
}

// WindowAggregator accumulates 1-second samples into a reporting window summary.
type WindowAggregator struct {
	count           int
	osInfo          string
	cpuCores        int
	cpuSum          float64
	cpuMax          float64
	cpuUserSum      float64
	cpuSysSum       float64
	cpuIOwaitSum    float64
	cpuStealSum     float64
	coreSums        []float64
	coreSamples     int
	memSum          float64
	memMax          float64
	memCachedBytes  uint64
	memBuffersBytes uint64
	memTotalBytes   uint64
	swapUsedBytes   uint64
	swapTotalBytes  uint64
	diskSum         float64
	diskMax         float64
	diskTotalBytes  uint64
	diskReadSum     float64
	diskWriteSum    float64
	loadSum         float64
	loadMax         float64
	lastLoad5       float64
	lastLoad15      float64
	tasksRunning    int
	tasksTotal      int
	uptimeSec       uint64
	tempC           float64
	netRxRateSum    float64
	netTxRateSum    float64
	lastNetRx       uint64
	lastNetTx       uint64
}

// Add records one 1-second sample into the current window.
func (a *WindowAggregator) Add(s collector.HostSample) {
	a.count++
	if s.OSInfo != "" {
		a.osInfo = s.OSInfo
	}
	if s.CPUCores > 0 {
		a.cpuCores = s.CPUCores
	}
	if s.MemTotalBytes > 0 {
		a.memTotalBytes = s.MemTotalBytes
	}
	if s.DiskTotalBytes > 0 {
		a.diskTotalBytes = s.DiskTotalBytes
	}
	a.memCachedBytes = s.MemCachedBytes
	a.memBuffersBytes = s.MemBuffersBytes
	a.swapUsedBytes = s.SwapUsedBytes
	a.swapTotalBytes = s.SwapTotalBytes

	a.cpuSum += s.CPUPct
	a.cpuUserSum += s.CPUUserPct
	a.cpuSysSum += s.CPUSysPct
	a.cpuIOwaitSum += s.CPUIOWaitPct
	a.cpuStealSum += s.CPUStealPct

	if len(s.CoreCPUPcts) > 0 {
		if len(a.coreSums) != len(s.CoreCPUPcts) {
			a.coreSums = make([]float64, len(s.CoreCPUPcts))
			a.coreSamples = 0
		}
		a.coreSamples++
		for i, v := range s.CoreCPUPcts {
			a.coreSums[i] += v
		}
	}

	a.memSum += s.MemPct
	a.diskSum += s.DiskPct
	a.diskReadSum += s.DiskReadRate
	a.diskWriteSum += s.DiskWriteRate
	a.loadSum += s.Load1
	a.lastLoad5 = s.Load5
	a.lastLoad15 = s.Load15
	a.tasksRunning = s.TasksRunning
	a.tasksTotal = s.TasksTotal
	a.uptimeSec = s.UptimeSec
	if s.TempC > 0 {
		a.tempC = s.TempC
	}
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
	var coreAvgs []float64
	if a.coreSamples > 0 && len(a.coreSums) > 0 {
		coreAvgs = make([]float64, len(a.coreSums))
		cs := float64(a.coreSamples)
		for i, sum := range a.coreSums {
			coreAvgs[i] = sum / cs
		}
	}

	out := WindowSummary{
		SampleCount:     a.count,
		OSInfo:          a.osInfo,
		CPUCores:        a.cpuCores,
		CPUAvgPct:       a.cpuSum / n,
		CPUMaxPct:       a.cpuMax,
		CPUUserPct:      a.cpuUserSum / n,
		CPUSysPct:       a.cpuSysSum / n,
		CPUIOWaitPct:    a.cpuIOwaitSum / n,
		CPUStealPct:     a.cpuStealSum / n,
		CoreCPUPcts:     coreAvgs,
		MemAvgPct:       a.memSum / n,
		MemMaxPct:       a.memMax,
		MemCachedBytes:  a.memCachedBytes,
		MemBuffersBytes: a.memBuffersBytes,
		MemTotalBytes:   a.memTotalBytes,
		SwapUsedBytes:   a.swapUsedBytes,
		SwapTotalBytes:  a.swapTotalBytes,
		DiskAvgPct:      a.diskSum / n,
		DiskMaxPct:      a.diskMax,
		DiskTotalBytes:  a.diskTotalBytes,
		DiskReadRate:    a.diskReadSum / n,
		DiskWriteRate:   a.diskWriteSum / n,
		Load1Avg:        a.loadSum / n,
		Load1Max:        a.loadMax,
		Load5:           a.lastLoad5,
		Load15:          a.lastLoad15,
		TasksRunning:    a.tasksRunning,
		TasksTotal:      a.tasksTotal,
		UptimeSec:       a.uptimeSec,
		TempC:           a.tempC,
		NetRxRate:       a.netRxRateSum / n,
		NetTxRate:       a.netTxRateSum / n,
		NetRxBytes:      a.lastNetRx,
		NetTxBytes:      a.lastNetTx,
	}
	*a = WindowAggregator{}
	return out, true
}
