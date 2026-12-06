package collector

import (
	"math"
	"testing"
)

func TestParseProcStatAndCPUDelta(t *testing.T) {
	sample1 := []byte("cpu  1000 0 200 8800 0 0 0 0 0 0\ncpu0 500 0 100 4400 0 0 0 0 0 0\n")
	sample2 := []byte("cpu  1250 0 250 9500 0 0 0 0 0 0\n")

	j1, ok := ParseProcStat(sample1)
	if !ok {
		t.Fatal("expected ParseProcStat sample1 to succeed")
	}
	if cores := ParseProcStatCores(sample1); cores != 1 {
		t.Fatalf("expected 1 CPU core, got %d", cores)
	}
	j2, ok := ParseProcStat(sample2)
	if !ok {
		t.Fatal("expected ParseProcStat sample2 to succeed")
	}

	// totalDelta = 1000, idleDelta = 700 => busy = 30.0%
	pct := ComputeCPUPct(j1, j2)
	if math.Abs(pct-30.0) > 0.01 {
		t.Fatalf("expected 30.0%% CPU, got %.2f%%", pct)
	}
}

func TestParseProcMeminfo(t *testing.T) {
	data := []byte("MemTotal:        1000000 kB\nMemFree:          100000 kB\nMemAvailable:     250000 kB\n")
	used, total, pct, ok := ParseProcMeminfo(data)
	if !ok {
		t.Fatal("expected ParseProcMeminfo to succeed")
	}
	if total != 1000000*1024 || used != 750000*1024 || math.Abs(pct-75.0) > 0.01 {
		t.Fatalf("unexpected meminfo: used=%d total=%d pct=%.2f", used, total, pct)
	}

	// Fallback without MemAvailable.
	legacy := []byte("MemTotal: 1000 kB\nMemFree: 200 kB\nBuffers: 100 kB\nCached: 200 kB\n")
	_, _, pct2, ok := ParseProcMeminfo(legacy)
	if !ok || math.Abs(pct2-50.0) > 0.01 {
		t.Fatalf("expected legacy 50%% meminfo, got %.2f%% (ok=%v)", pct2, ok)
	}
}

func TestParseProcLoadavgAndNetDev(t *testing.T) {
	load, ok := ParseProcLoadavg([]byte("0.42 0.35 0.28 1/128 4521\n"))
	if !ok || math.Abs(load-0.42) > 0.001 {
		t.Fatalf("expected load 0.42, got %.2f (ok=%v)", load, ok)
	}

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
