package aggregator

import (
	"testing"

	"github.com/yourwayai/Pit-Viper/internal/agent/collector"
)

func TestWindowAggregatorAvgAndMax(t *testing.T) {
	var agg WindowAggregator

	if _, ok := agg.Flush(); ok {
		t.Fatal("expected empty flush to return ok=false")
	}

	agg.Add(collector.HostSample{CPUPct: 10, MemPct: 40, DiskPct: 50, Load1: 0.5, NetRxBytes: 100, NetTxBytes: 200})
	agg.Add(collector.HostSample{CPUPct: 90, MemPct: 60, DiskPct: 50, Load1: 1.5, NetRxBytes: 300, NetTxBytes: 500})

	summary, ok := agg.Flush()
	if !ok {
		t.Fatal("expected flush to return ok=true")
	}
	if summary.SampleCount != 2 {
		t.Fatalf("expected SampleCount=2, got %d", summary.SampleCount)
	}
	if summary.CPUAvgPct != 50 || summary.CPUMaxPct != 90 {
		t.Fatalf("unexpected CPU avg/max: %+v", summary)
	}
	if summary.MemAvgPct != 50 || summary.MemMaxPct != 60 {
		t.Fatalf("unexpected Mem avg/max: %+v", summary)
	}
	if summary.NetRxBytes != 300 || summary.NetTxBytes != 500 {
		t.Fatalf("unexpected Net counters: %+v", summary)
	}

	if _, ok := agg.Flush(); ok {
		t.Fatal("expected aggregator state to reset after flush")
	}
}
