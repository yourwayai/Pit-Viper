//go:build linux

package collector

import (
	"context"
	"io"
	"os"
	"syscall"
	"time"
)

// LinuxHostCollector reads Linux /proc and statfs directly with a reusable 8 KiB buffer.
type LinuxHostCollector struct {
	buf       [8192]byte
	hasPrev   bool
	prevCPU   CPUJiffies
	prevNetRx uint64
	prevNetTx uint64
	prevTS    time.Time
}

// NewHostCollector constructs the read-only Linux /proc host collector.
func NewHostCollector() *LinuxHostCollector {
	return &LinuxHostCollector{}
}

// Sample reads CPU, memory, load, root disk usage, and NIC counters into the reusable buffer.
func (c *LinuxHostCollector) Sample(ctx context.Context) (HostSample, error) {
	if err := ctx.Err(); err != nil {
		return HostSample{}, err
	}

	now := time.Now()
	out := HostSample{TS: now}

	if data, err := c.readProcFile("/proc/stat"); err == nil {
		if cores := ParseProcStatCores(data); cores > 0 {
			out.CPUCores = cores
		}
		if jiffies, ok := ParseProcStat(data); ok {
			if c.hasPrev {
				out.CPUPct = ComputeCPUPct(c.prevCPU, jiffies)
			}
			c.prevCPU = jiffies
		}
	}

	if data, err := c.readProcFile("/proc/meminfo"); err == nil {
		if used, total, pct, ok := ParseProcMeminfo(data); ok {
			out.MemUsedBytes = used
			out.MemTotalBytes = total
			out.MemPct = pct
		}
	}

	if data, err := c.readProcFile("/proc/loadavg"); err == nil {
		if load1, ok := ParseProcLoadavg(data); ok {
			out.Load1 = load1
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

	if data, err := c.readProcFile("/proc/net/dev"); err == nil {
		if rx, tx, ok := ParseProcNetDev(data); ok {
			out.NetRxBytes = rx
			out.NetTxBytes = tx
			if c.hasPrev {
				dt := now.Sub(c.prevTS).Seconds()
				if dt > 0 {
					if rx >= c.prevNetRx {
						out.NetRxRate = float64(rx-c.prevNetRx) / dt
					}
					if tx >= c.prevNetTx {
						out.NetTxRate = float64(tx-c.prevNetTx) / dt
					}
				}
			}
			c.prevNetRx = rx
			c.prevNetTx = tx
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
