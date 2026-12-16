package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/agent/aggregator"
	"github.com/yourwayai/Pit-Viper/internal/agent/collector"
	"github.com/yourwayai/Pit-Viper/internal/agent/transport"
	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

var (
	version = "dev"
	commit  = "none"
)

type agentDownlink struct {
	Type    string
	Payload json.RawMessage
}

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

	probeSched := collector.NewProbeScheduler(collector.NewProbeRunner())
	streamOut := make(chan []byte, 2)
	streamCommands := make(chan agentDownlink, 4)
	if client != nil {
		go runWebSocket(ctx, client, streamOut, streamCommands)
	}
	var streamUntil time.Time

	var agg aggregator.WindowAggregator
	log.Printf("pit-viper-agent (%s, %s, %s) started (report_interval=%s)", agentFlavor, version, commit, reportInterval)

	sampleTicker := time.NewTicker(time.Second)
	defer sampleTicker.Stop()
	reportTicker := time.NewTicker(reportInterval)
	defer reportTicker.Stop()
	probeTicker := time.NewTicker(5 * time.Second)
	defer probeTicker.Stop()

	applyProbes := func(upd *protocol.UpdateProbesPayload) {
		if upd == nil {
			return
		}
		if err := probeSched.ApplyUpdate(*upd); err != nil {
			log.Printf("probe config rejected: %v", err)
		}
	}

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
			if time.Now().Before(streamUntil) && client != nil {
				if frame := streamMetricEnvelope(sample); frame != nil {
					select {
					case streamOut <- frame:
					default:
					}
				}
			}
		case cmd := <-streamCommands:
			switch cmd.Type {
			case protocol.CmdSetStream:
				var cfg struct {
					Enabled    bool `json:"enabled"`
					IntervalMS int  `json:"interval_ms"`
					TTLSec     int  `json:"ttl_sec"`
				}
				if json.Unmarshal(cmd.Payload, &cfg) == nil {
					if cfg.IntervalMS < protocol.MinStreamIntervalMS {
						cfg.IntervalMS = protocol.MinStreamIntervalMS
					}
					if cfg.TTLSec <= 0 {
						cfg.TTLSec = 60
					}
					if cfg.TTLSec > protocol.MaxStreamTTLSec {
						cfg.TTLSec = protocol.MaxStreamTTLSec
					}
					if cfg.Enabled {
						streamUntil = time.Now().Add(time.Duration(cfg.TTLSec) * time.Second)
					} else {
						streamUntil = time.Time{}
					}
				}
			case protocol.CmdUpdateProbes:
				handleProbeDownlink(cmd, applyProbes)
			}
		case now := <-reportTicker.C:
			summary, ok := agg.Flush()
			if !ok || client == nil {
				continue
			}
			upd, err := sendSummary(ctx, client, now, summary, probeSched.Revision())
			if err != nil {
				log.Printf("report error: %v", err)
				continue
			}
			applyProbes(upd)
		case now := <-probeTicker.C:
			if client == nil {
				continue
			}
			results := probeSched.RunDue(ctx, now)
			if len(results) == 0 {
				continue
			}
			upd, err := sendProbeResults(ctx, client, now, results)
			if err != nil {
				log.Printf("probe report error: %v", err)
				continue
			}
			applyProbes(upd)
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
