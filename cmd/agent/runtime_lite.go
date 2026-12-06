//go:build lite

package main

import (
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/agent/aggregator"
	"github.com/yourwayai/Pit-Viper/internal/agent/transport"
)

const agentFlavor = "lite"

func applyRuntimeTuning() {
	runtime.MemProfileRate = 0
	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(1)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(25)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(10 << 20)
	}
}

func sendSummary(ctx context.Context, client *transport.Client, now time.Time, summary aggregator.WindowSummary) error {
	return client.PostMetricSummary(ctx, now, summary)
}
