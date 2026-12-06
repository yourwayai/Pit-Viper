package collector

import (
	"math"
	"testing"
)

func TestParseProcStatAndCPUBreakdown(t *testing.T) {
	sample1 := []byte("cpu  1000 0 200 8800 0 0 0 0 0 0\ncpu0 500 0 100 4400 0 0 0 0 0 0\ncpu1 500 0 100 4400 0 0 0 0 0 0\n")
	sample2 := []byte("cpu  1250 0 250 9400 50 0 0 50 0 0\ncpu0 700 0 125 4575 0 0 0 0 0 0\ncpu1 550 0 125 4825 50 0 0 50 0 0\n")

	agg1, cores1, ok := ParseProcStatAll(sample1)
	if !ok || len(cores1) != 2 {
		t.Fatalf("expected 2 cores, got %d (ok=%v)", len(cores1), ok)
	}
	agg2, cores2, ok := ParseProcStatAll(sample2)
	if !ok || len(cores2) != 2 {
		t.Fatalf("expected 2 cores in sample2, got %d", len(cores2))
	}

	// totalDelta = 1000: user=250 (25%), sys=50 (5%), idle=650 (600 idle + 50 iowait => 65%), steal=50 (5%), busy=35%
	bd := ComputeCPUBreakdown(agg1, agg2)
	if math.Abs(bd.TotalPct-35.0) > 0.01 || math.Abs(bd.UserPct-25.0) > 0.01 || math.Abs(bd.SysPct-5.0) > 0.01 || math.Abs(bd.IOwaitPct-5.0) > 0.01 || math.Abs(bd.StealPct-5.0) > 0.01 {
		t.Fatalf("unexpected CPU breakdown: %+v", bd)
	}

	// Legacy helper compatibility
	j1, _ := ParseProcStat(sample1)
	j2, _ := ParseProcStat(sample2)
	if math.Abs(ComputeCPUPct(j1, j2)-35.0) > 0.01 {
		t.Fatalf("ComputeCPUPct mismatch")
	}
	if ParseProcStatCores(sample1) != 2 {
		t.Fatalf("expected 2 cores")
	}
}

func TestParseProcMeminfoDetailed(t *testing.T) {
	data := []byte("MemTotal: 1000000 kB\nMemFree: 100000 kB\nMemAvailable: 250000 kB\nBuffers: 50000 kB\nCached: 100000 kB\nSReclaimable: 20000 kB\nSwapTotal: 500000 kB\nSwapFree: 400000 kB\n")
	d, ok := ParseProcMeminfoDetailed(data)
	if !ok {
		t.Fatal("expected ParseProcMeminfoDetailed to succeed")
	}
	if d.TotalBytes != 1000000*1024 || d.UsedBytes != 750000*1024 || math.Abs(d.UsedPct-75.0) > 0.01 {
		t.Fatalf("unexpected mem detail: %+v", d)
	}
	if d.CachedBytes != 120000*1024 || d.BuffersBytes != 50000*1024 {
		t.Fatalf("unexpected cached/buffers: %+v", d)
	}
	if d.SwapTotalBytes != 500000*1024 || d.SwapUsedBytes != 100000*1024 || math.Abs(d.SwapPct-20.0) > 0.01 {
		t.Fatalf("unexpected swap detail: %+v", d)
	}
}

func TestParseProcLoadUptimeDiskAndThermal(t *testing.T) {
	ld, ok := ParseProcLoadavgDetailed([]byte("0.42 0.35 0.28 2/221 4521\n"))
	if !ok || math.Abs(ld.Load1-0.42) > 0.001 || math.Abs(ld.Load5-0.35) > 0.001 || ld.TasksRunning != 2 || ld.TasksTotal != 221 {
		t.Fatalf("unexpected load detail: %+v (ok=%v)", ld, ok)
	}

	up, ok := ParseProcUptime([]byte("21313.92 84819.96\n"))
	if !ok || up != 21313 {
		t.Fatalf("expected uptime 21313, got %d (ok=%v)", up, ok)
	}

	diskstats := []byte(`   7       0 loop0 0 0 0 0 0 0 0 0 0 0 0
 254       0 vda 100 0 10 0 50 0 20 0 0 0 0
 254       1 vda1 90 0 9 0 40 0 18 0 0 0 0
 259       0 nvme0n1 10 0 4 0 5 0 6 0 0 0 0
 259       1 nvme0n1p1 10 0 4 0 5 0 6 0 0 0 0
`)
	rd, wr, ok := ParseProcDiskstats(diskstats)
	// vda (10, 20) + nvme0n1 (4, 6) = 14 sectors read (7168 B), 26 sectors written (13312 B)
	if !ok || rd != 14*512 || wr != 26*512 {
		t.Fatalf("expected rd=7168 wr=13312, got rd=%d wr=%d ok=%v", rd, wr, ok)
	}

	temp, ok := ParseThermalMillideg([]byte("48500\n"))
	if !ok || math.Abs(temp-48.5) > 0.01 {
		t.Fatalf("expected 48.5C, got %.2f (ok=%v)", temp, ok)
	}

	osName := ParseOSReleaseName([]byte("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n"))
	if osName != "Debian 13" {
		t.Fatalf("expected 'Debian 13', got %q", osName)
	}
}

func TestParseProcNetDev(t *testing.T) {
	netDev := []byte(`Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999   100    0    0    0     0          0         0  9999999   100    0    0    0     0       0          0
  eth0:    1500    10    0    0    0     0          0         0     2500    12    0    0    0     0       0          0
  eth1:     500     5    0    0    0     0          0         0     1500     8    0    0    0     0       0          0
`)
	rx, tx, ok := ParseProcNetDev(netDev)
	if !ok || rx != 2000 || tx != 4000 {
		t.Fatalf("expected rx=2000 tx=4000 (skipping lo), got rx=%d tx=%d ok=%v", rx, tx, ok)
	}
}
