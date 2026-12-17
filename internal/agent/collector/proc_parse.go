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

// CPUTimes holds detailed cumulative CPU time components from /proc/stat.
type CPUTimes struct {
	Total  uint64
	User   uint64
	System uint64
	Idle   uint64
	IOwait uint64
	Steal  uint64
}

// CPUBreakdown holds percentage breakdown across CPU execution states.
type CPUBreakdown struct {
	TotalPct  float64
	UserPct   float64
	SysPct    float64
	IOwaitPct float64
	StealPct  float64
}

// MemDetail holds detailed memory and swap usage parsed from /proc/meminfo.
type MemDetail struct {
	UsedBytes      uint64
	CachedBytes    uint64
	BuffersBytes   uint64
	AvailableBytes uint64
	TotalBytes     uint64
	UsedPct        float64
	SwapUsedBytes  uint64
	SwapTotalBytes uint64
	SwapPct        float64
}

// LoadDetail holds 1/5/15-minute load averages and task counts from /proc/loadavg.
type LoadDetail struct {
	Load1        float64
	Load5        float64
	Load15       float64
	TasksRunning int
	TasksTotal   int
}

func parseCPULine(fields []string) (CPUTimes, bool) {
	if len(fields) < 5 {
		return CPUTimes{}, false
	}
	var vals [10]uint64
	n := min(len(fields)-1, len(vals))
	var total uint64
	for i := range n {
		v, err := strconv.ParseUint(fields[i+1], 10, 64)
		if err != nil {
			return CPUTimes{}, false
		}
		vals[i] = v
		total += v
	}
	return CPUTimes{
		Total:  total,
		User:   vals[0] + vals[1],           // user + nice
		System: vals[2] + vals[5] + vals[6], // system + irq + softirq
		Idle:   vals[3] + vals[4],           // idle + iowait
		IOwait: vals[4],
		Steal:  vals[7],
	}, true
}

// ParseProcStatAll parses aggregate CPU and per-core CPU times from /proc/stat.
func ParseProcStatAll(data []byte) (agg CPUTimes, cores []CPUTimes, ok bool) {
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		s := strings.TrimSpace(string(line))
		if !strings.HasPrefix(s, "cpu") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) < 5 {
			continue
		}
		if fields[0] == "cpu" {
			t, parsed := parseCPULine(fields)
			if parsed {
				agg = t
				ok = true
			}
			continue
		}
		if len(fields[0]) >= 4 && fields[0][3] >= '0' && fields[0][3] <= '9' {
			if t, parsed := parseCPULine(fields); parsed {
				cores = append(cores, t)
			}
		}
	}
	return agg, cores, ok
}

// ParseProcStat parses aggregate CPU jiffies from the first "cpu " line of /proc/stat.
func ParseProcStat(data []byte) (CPUJiffies, bool) {
	agg, _, ok := ParseProcStatAll(data)
	if !ok {
		return CPUJiffies{}, false
	}
	return CPUJiffies{Total: agg.Total, Idle: agg.Idle}, true
}

// ParseProcStatCores counts logical CPU entries (cpu0, cpu1, ...) in /proc/stat.
func ParseProcStatCores(data []byte) int {
	_, cores, _ := ParseProcStatAll(data)
	return len(cores)
}

// ComputeCPUPct calculates CPU utilization percentage from two consecutive /proc/stat samples.
func ComputeCPUPct(prev, curr CPUJiffies) float64 {
	return ComputeCPUBreakdown(
		CPUTimes{Total: prev.Total, Idle: prev.Idle},
		CPUTimes{Total: curr.Total, Idle: curr.Idle},
	).TotalPct
}

// ComputeCPUBreakdown calculates total, user, system, iowait, and steal CPU percentages.
func ComputeCPUBreakdown(prev, curr CPUTimes) CPUBreakdown {
	if curr.Total <= prev.Total {
		return CPUBreakdown{}
	}
	totalDelta := float64(curr.Total - prev.Total)
	clamp := func(v float64) float64 {
		if v < 0 {
			return 0
		}
		if v > 100 {
			return 100
		}
		return v
	}
	diff := func(a, b uint64) float64 {
		if b >= a {
			return float64(b-a) / totalDelta * 100.0
		}
		return 0
	}

	idlePct := diff(prev.Idle, curr.Idle)
	return CPUBreakdown{
		TotalPct:  clamp(100.0 - idlePct),
		UserPct:   clamp(diff(prev.User, curr.User)),
		SysPct:    clamp(diff(prev.System, curr.System)),
		IOwaitPct: clamp(diff(prev.IOwait, curr.IOwait)),
		StealPct:  clamp(diff(prev.Steal, curr.Steal)),
	}
}

// ParseProcMeminfoDetailed extracts detailed RAM, buffers/cache, and Swap metrics from /proc/meminfo.
func ParseProcMeminfoDetailed(data []byte) (MemDetail, bool) {
	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB, sreclaimKB uint64
	var swapTotalKB, swapFreeKB uint64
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
		case "SReclaimable":
			sreclaimKB = val
		case "SwapTotal":
			swapTotalKB = val
		case "SwapFree":
			swapFreeKB = val
		}
	}

	if !hasTotal || memTotalKB == 0 {
		return MemDetail{}, false
	}
	if !hasAvail {
		memAvailKB = memFreeKB + buffersKB + cachedKB
	}
	if memAvailKB > memTotalKB {
		memAvailKB = memTotalKB
	}

	totalBytes := memTotalKB * 1024
	availBytes := memAvailKB * 1024
	usedBytes := totalBytes - availBytes

	var swapUsedKB uint64
	if swapTotalKB > swapFreeKB {
		swapUsedKB = swapTotalKB - swapFreeKB
	}
	var swapPct float64
	if swapTotalKB > 0 {
		swapPct = float64(swapUsedKB) / float64(swapTotalKB) * 100.0
	}

	return MemDetail{
		UsedBytes:      usedBytes,
		CachedBytes:    (cachedKB + sreclaimKB) * 1024,
		BuffersBytes:   buffersKB * 1024,
		AvailableBytes: availBytes,
		TotalBytes:     totalBytes,
		UsedPct:        float64(usedBytes) / float64(totalBytes) * 100.0,
		SwapUsedBytes:  swapUsedKB * 1024,
		SwapTotalBytes: swapTotalKB * 1024,
		SwapPct:        swapPct,
	}, true
}

// ParseProcMeminfo extracts used/total bytes and percentage from /proc/meminfo.
func ParseProcMeminfo(data []byte) (usedBytes, totalBytes uint64, usedPct float64, ok bool) {
	d, ok := ParseProcMeminfoDetailed(data)
	if !ok {
		return 0, 0, 0, false
	}
	return d.UsedBytes, d.TotalBytes, d.UsedPct, true
}

// ParseProcLoadavgDetailed parses 1m/5m/15m load averages and running/total tasks from /proc/loadavg.
func ParseProcLoadavgDetailed(data []byte) (LoadDetail, bool) {
	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return LoadDetail{}, false
	}
	l1, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return LoadDetail{}, false
	}
	out := LoadDetail{Load1: l1}
	if len(fields) >= 3 {
		if l5, err := strconv.ParseFloat(fields[1], 64); err == nil {
			out.Load5 = l5
		}
		if l15, err := strconv.ParseFloat(fields[2], 64); err == nil {
			out.Load15 = l15
		}
	}
	if len(fields) >= 4 {
		if slash := strings.IndexByte(fields[3], '/'); slash > 0 {
			if r, err := strconv.Atoi(fields[3][:slash]); err == nil {
				out.TasksRunning = r
			}
			if tot, err := strconv.Atoi(fields[3][slash+1:]); err == nil {
				out.TasksTotal = tot
			}
		}
	}
	return out, true
}

// ParseProcLoadavg parses the 1-minute load average from /proc/loadavg.
func ParseProcLoadavg(data []byte) (float64, bool) {
	d, ok := ParseProcLoadavgDetailed(data)
	return d.Load1, ok
}

// ParseProcUptime parses integer uptime seconds from /proc/uptime.
func ParseProcUptime(data []byte) (uint64, bool) {
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}
	sec, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || sec < 0 {
		return 0, false
	}
	return uint64(sec), true
}

// ParseProcNetDev sums cumulative rx_bytes and tx_bytes across all non-loopback interfaces.
func ParseProcNetDev(data []byte) (rxBytes, txBytes uint64, ok bool) {
	lines := bytes.Split(data, []byte{'\n'})
	for i, line := range lines {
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

// ParseProcDiskstats sums read and written bytes (512-byte sectors) across whole block devices.
func ParseProcDiskstats(data []byte) (readBytes, writeBytes uint64, ok bool) {
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		fields := strings.Fields(string(line))
		if len(fields) < 10 {
			continue
		}
		dev := fields[2]
		if !isWholeDiskName(dev) {
			continue
		}
		readSectors, err1 := strconv.ParseUint(fields[5], 10, 64)
		writeSectors, err2 := strconv.ParseUint(fields[9], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		readBytes += readSectors * 512
		writeBytes += writeSectors * 512
		ok = true
	}
	return readBytes, writeBytes, ok
}

func isWholeDiskName(dev string) bool {
	for _, prefix := range []string{"sd", "vd", "xvd", "hd"} {
		if strings.HasPrefix(dev, prefix) && len(dev) > len(prefix) {
			tail := dev[len(prefix):]
			for i := 0; i < len(tail); i++ {
				if tail[i] < 'a' || tail[i] > 'z' {
					return false
				}
			}
			return true
		}
	}
	if strings.HasPrefix(dev, "nvme") && !strings.Contains(dev, "p") {
		return strings.Contains(dev, "n")
	}
	if strings.HasPrefix(dev, "mmcblk") && !strings.Contains(dev, "p") {
		return len(dev) > len("mmcblk")
	}
	return false
}

// ParseThermalMillideg parses a sysfs thermal_zone temp file (millidegrees Celsius) into °C.
func ParseThermalMillideg(data []byte) (float64, bool) {
	v, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v / 1000.0, true
}

// ParseOSReleaseName extracts a concise distro name like "Debian 13" or "Ubuntu 24.04" from /etc/os-release.
func ParseOSReleaseName(data []byte) string {
	var id, version, pretty string
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		s := strings.TrimSpace(string(line))
		if eq := strings.IndexByte(s, '='); eq > 0 {
			k := s[:eq]
			v := strings.Trim(s[eq+1:], `"'`)
			switch k {
			case "ID":
				id = v
			case "VERSION_ID":
				version = v
			case "PRETTY_NAME":
				pretty = v
			}
		}
	}
	if id != "" {
		name := strings.ToUpper(id[:1]) + id[1:]
		if version != "" {
			return name + " " + version
		}
		return name
	}
	return pretty
}
