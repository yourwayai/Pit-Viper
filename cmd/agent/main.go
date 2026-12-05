package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/agent/aggregator"
	"github.com/yourwayai/Pit-Viper/internal/agent/collector"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	applyRuntimeTuning()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	hostCollector := collector.NewHostCollector()
	var agg aggregator.WindowAggregator

	log.Printf("pit-viper-agent (%s, %s, %s) started in strict read-only mode", agentFlavor, version, commit)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("pit-viper-agent shutting down")
			return
		case <-ticker.C:
			sample, err := hostCollector.Sample(ctx)
			if err != nil {
				continue
			}
			agg.Add(sample)
		}
	}
}
