//go:build lite

package main

import (
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/agent/aggregator"
	"github.com/yourwayai/Pit-Viper/internal/agent/collector"
	"github.com/yourwayai/Pit-Viper/internal/agent/transport"
	"github.com/yourwayai/Pit-Viper/internal/protocol"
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

func streamMetricEnvelope(collector.HostSample) []byte { return nil }

func runWebSocket(context.Context, *transport.Client, <-chan []byte, chan<- agentDownlink) {}

func handleProbeDownlink(agentDownlink, func(*protocol.UpdateProbesPayload)) {}

func sendSummary(ctx context.Context, client *transport.Client, now time.Time, summary aggregator.WindowSummary, probeRev int64) (*protocol.UpdateProbesPayload, error) {
	return client.PostMetricSummary(ctx, now, summary, probeRev)
}

func sendProbeResults(ctx context.Context, client *transport.Client, now time.Time, results []protocol.ProbeResultItem) (*protocol.UpdateProbesPayload, error) {
	return client.PostProbeResults(ctx, now, results)
}
