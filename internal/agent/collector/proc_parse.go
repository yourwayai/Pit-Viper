package collector

import (
	"bytes"
	"strconv"
	"strings"
)

// CPUJiffies holds cumulative CPU jiffies parsed from /proc/stat.
type CPUJiffies struct {
	Total uint64
	Idle  uint64
}

// ParseProcStat parses aggregate CPU jiffies from the first "cpu " line of /proc/stat.
func ParseProcStat(data []byte) (CPUJiffies, bool) {
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		s := strings.TrimSpace(string(line))
		if !strings.HasPrefix(s, "cpu ") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) < 5 {
			return CPUJiffies{}, false
		}
		var total, idle uint64
		for i := 1; i < len(fields); i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return CPUJiffies{}, false
			}
			total += v
			// field 4 = idle, field 5 = iowait
			if i == 4 || i == 5 {
				idle += v
			}
		}
		return CPUJiffies{Total: total, Idle: idle}, true
	}
	return CPUJiffies{}, false
}

// ParseProcStatCores counts logical CPU entries (cpu0, cpu1, ...) in /proc/stat.
func ParseProcStatCores(data []byte) int {
	cores := 0
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) >= 4 && line[0] == 'c' && line[1] == 'p' && line[2] == 'u' && line[3] >= '0' && line[3] <= '9' {
			cores++
		}
	}
	return cores
}

// ComputeCPUPct calculates CPU utilization percentage from two consecutive /proc/stat samples.
func ComputeCPUPct(prev, curr CPUJiffies) float64 {
	if curr.Total <= prev.Total {
		return 0
	}
	totalDelta := curr.Total - prev.Total
	var idleDelta uint64
	if curr.Idle >= prev.Idle {
		idleDelta = curr.Idle - prev.Idle
	}
	if idleDelta >= totalDelta {
		return 0
	}
	busy := float64(totalDelta-idleDelta) / float64(totalDelta) * 100.0
	if busy < 0 {
		return 0
	}
	if busy > 100 {
		return 100
	}
	return busy
}

// ParseProcMeminfo extracts used/total bytes and percentage from /proc/meminfo.
func ParseProcMeminfo(data []byte) (usedBytes, totalBytes uint64, usedPct float64, ok bool) {
	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB uint64
	var hasTotal, hasAvail bool

	for _, line := range bytes.Split(data, []byte{'\n'}) {
		s := strings.TrimSpace(string(line))
		if s == "" {
			continue
		}
		colon := strings.IndexByte(s, ':')
		if colon <= 0 {
			continue
		}
		key := s[:colon]
		fields := strings.Fields(s[colon+1:])
		if len(fields) == 0 {
			continue
		}
		val, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "MemTotal":
			memTotalKB = val
			hasTotal = true
		case "MemAvailable":
			memAvailKB = val
			hasAvail = true
		case "MemFree":
			memFreeKB = val
		case "Buffers":
			buffersKB = val
		case "Cached":
			cachedKB = val
		}
	}

	if !hasTotal || memTotalKB == 0 {
		return 0, 0, 0, false
	}
	if !hasAvail {
		memAvailKB = memFreeKB + buffersKB + cachedKB
	}
	if memAvailKB > memTotalKB {
		memAvailKB = memTotalKB
	}

	totalBytes = memTotalKB * 1024
	usedBytes = (memTotalKB - memAvailKB) * 1024
	usedPct = float64(usedBytes) / float64(totalBytes) * 100.0
	return usedBytes, totalBytes, usedPct, true
}

// ParseProcLoadavg parses the 1-minute load average from /proc/loadavg.
func ParseProcLoadavg(data []byte) (float64, bool) {
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// ParseProcNetDev sums cumulative rx_bytes and tx_bytes across all non-loopback interfaces.
func ParseProcNetDev(data []byte) (rxBytes, txBytes uint64, ok bool) {
	lines := bytes.Split(data, []byte{'\n'})
	for i, line := range lines {
		// Skip the 2 header lines in /proc/net/dev.
		if i < 2 {
			continue
		}
		s := strings.TrimSpace(string(line))
		if s == "" {
			continue
		}
		colon := strings.IndexByte(s, ':')
		if colon <= 0 {
			continue
		}
		iface := strings.TrimSpace(s[:colon])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(s[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rxBytes += rx
		txBytes += tx
		ok = true
	}
	return rxBytes, txBytes, ok
}
