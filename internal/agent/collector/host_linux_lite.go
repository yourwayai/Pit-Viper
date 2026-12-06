//go:build linux

package collector

import (
	"context"
	"io"
	"os"
	"runtime"
	"syscall"
	"time"
)

// LinuxHostCollector reads Linux /proc and statfs directly with a reusable 8 KiB buffer.
type LinuxHostCollector struct {
	buf           [8192]byte
	osInfo        string
	osChecked     bool
	hasPrev       bool
	prevCPU       CPUTimes
	prevCoreCPUs  []CPUTimes
	prevNetRx     uint64
	prevNetTx     uint64
	prevDiskRead  uint64
	prevDiskWrite uint64
	prevTS        time.Time
}

// NewHostCollector constructs the read-only Linux /proc host collector.
func NewHostCollector() *LinuxHostCollector {
	return &LinuxHostCollector{}
}

// Sample reads CPU, per-core CPU, memory/swap, load, uptime, disk space/IO, thermal, and NIC counters.
func (c *LinuxHostCollector) Sample(ctx context.Context) (HostSample, error) {
	if err := ctx.Err(); err != nil {
		return HostSample{}, err
	}

	now := time.Now()
	out := HostSample{TS: now}

	if !c.osChecked {
		c.osChecked = true
		distro := "Linux"
		if data, err := c.readProcFile("/etc/os-release"); err == nil {
			if name := ParseOSReleaseName(data); name != "" {
				distro = name
			}
		}
		c.osInfo = distro + " / " + runtime.GOARCH
	}
	out.OSInfo = c.osInfo

	var dt float64
	if c.hasPrev {
		dt = now.Sub(c.prevTS).Seconds()
	}

	if data, err := c.readProcFile("/proc/stat"); err == nil {
		if agg, cores, ok := ParseProcStatAll(data); ok {
			out.CPUCores = len(cores)
			if c.hasPrev {
				bd := ComputeCPUBreakdown(c.prevCPU, agg)
				out.CPUPct = bd.TotalPct
				out.CPUUserPct = bd.UserPct
				out.CPUSysPct = bd.SysPct
				out.CPUIOWaitPct = bd.IOwaitPct
				out.CPUStealPct = bd.StealPct
				if len(c.prevCoreCPUs) == len(cores) && len(cores) > 0 {
					out.CoreCPUPcts = make([]float64, len(cores))
					for i := range cores {
						out.CoreCPUPcts[i] = ComputeCPUBreakdown(c.prevCoreCPUs[i], cores[i]).TotalPct
					}
				}
			}
			c.prevCPU = agg
			c.prevCoreCPUs = append(c.prevCoreCPUs[:0], cores...)
		}
	}

	if data, err := c.readProcFile("/proc/meminfo"); err == nil {
		if m, ok := ParseProcMeminfoDetailed(data); ok {
			out.MemUsedBytes = m.UsedBytes
			out.MemCachedBytes = m.CachedBytes
			out.MemBuffersBytes = m.BuffersBytes
			out.MemTotalBytes = m.TotalBytes
			out.MemPct = m.UsedPct
			out.SwapUsedBytes = m.SwapUsedBytes
			out.SwapTotalBytes = m.SwapTotalBytes
		}
	}

	if data, err := c.readProcFile("/proc/loadavg"); err == nil {
		if ld, ok := ParseProcLoadavgDetailed(data); ok {
			out.Load1 = ld.Load1
			out.Load5 = ld.Load5
			out.Load15 = ld.Load15
			out.TasksRunning = ld.TasksRunning
			out.TasksTotal = ld.TasksTotal
		}
	}

	if data, err := c.readProcFile("/proc/uptime"); err == nil {
		if up, ok := ParseProcUptime(data); ok {
			out.UptimeSec = up
		}
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 && st.Bsize > 0 {
		bsize := uint64(st.Bsize)
		total := st.Blocks * bsize
		avail := st.Bavail * bsize
		if total >= avail {
			used := total - avail
			out.DiskTotalBytes = total
			out.DiskUsedBytes = used
			out.DiskPct = float64(used) / float64(total) * 100.0
		}
	}

	if data, err := c.readProcFile("/proc/diskstats"); err == nil {
		if rd, wr, ok := ParseProcDiskstats(data); ok {
			out.DiskReadBytes = rd
			out.DiskWriteBytes = wr
			if c.hasPrev && dt > 0 {
				if rd >= c.prevDiskRead {
					out.DiskReadRate = float64(rd-c.prevDiskRead) / dt
				}
				if wr >= c.prevDiskWrite {
					out.DiskWriteRate = float64(wr-c.prevDiskWrite) / dt
				}
			}
			c.prevDiskRead = rd
			c.prevDiskWrite = wr
		}
	}

	if data, err := c.readProcFile("/proc/net/dev"); err == nil {
		if rx, tx, ok := ParseProcNetDev(data); ok {
			out.NetRxBytes = rx
			out.NetTxBytes = tx
			if c.hasPrev && dt > 0 {
				if rx >= c.prevNetRx {
					out.NetRxRate = float64(rx-c.prevNetRx) / dt
				}
				if tx >= c.prevNetTx {
					out.NetTxRate = float64(tx-c.prevNetTx) / dt
				}
			}
			c.prevNetRx = rx
			c.prevNetTx = tx
		}
	}

	if data, err := c.readProcFile("/sys/class/thermal/thermal_zone0/temp"); err == nil {
		if tempC, ok := ParseThermalMillideg(data); ok {
			out.TempC = tempC
		}
	}

	c.prevTS = now
	c.hasPrev = true
	return out, nil
}

func (c *LinuxHostCollector) readProcFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	n, err := io.ReadFull(f, c.buf[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	return c.buf[:n], nil
}
