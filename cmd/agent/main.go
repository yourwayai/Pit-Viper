package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/agent/aggregator"
	"github.com/yourwayai/Pit-Viper/internal/agent/collector"
	"github.com/yourwayai/Pit-Viper/internal/agent/transport"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	applyRuntimeTuning()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reportInterval := loadReportInterval()
	serverURL := os.Getenv("PITVIPER_SERVER_URL")
	nodeID := os.Getenv("PITVIPER_NODE_ID")
	secret := os.Getenv("PITVIPER_AGENT_SECRET")

	var client *transport.Client
	if serverURL != "" && nodeID != "" && secret != "" {
		client = transport.NewClient(serverURL, nodeID, secret)
	} else {
		log.Printf("warning: PITVIPER_SERVER_URL, PITVIPER_NODE_ID, or PITVIPER_AGENT_SECRET unset; running in local dry-run sampling mode")
	}

	hostCollector := collector.NewHostCollector()
	// Prime baseline CPU and NIC deltas before entering the 1s loop.
	_, _ = hostCollector.Sample(ctx)

	var agg aggregator.WindowAggregator
	log.Printf("pit-viper-agent (%s, %s, %s) started (report_interval=%s)", agentFlavor, version, commit, reportInterval)

	sampleTicker := time.NewTicker(time.Second)
	defer sampleTicker.Stop()
	reportTicker := time.NewTicker(reportInterval)
	defer reportTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("pit-viper-agent shutting down")
			return
		case <-sampleTicker.C:
			sample, err := hostCollector.Sample(ctx)
			if err != nil {
				continue
			}
			agg.Add(sample)
		case now := <-reportTicker.C:
			summary, ok := agg.Flush()
			if !ok || client == nil {
				continue
			}
			if err := sendSummary(ctx, client, now, summary); err != nil {
				log.Printf("report error: %v", err)
			}
		}
	}
}

func loadReportInterval() time.Duration {
	if raw := os.Getenv("PITVIPER_REPORT_INTERVAL_SEC"); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec >= 5 {
			return time.Duration(sec) * time.Second
		}
	}
	return 30 * time.Second
}
