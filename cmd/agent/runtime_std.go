//go:build !lite

package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/agent/aggregator"
	"github.com/yourwayai/Pit-Viper/internal/agent/transport"
	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

const agentFlavor = "standard"

func applyRuntimeTuning() {}

func sendSummary(ctx context.Context, client *transport.Client, now time.Time, summary aggregator.WindowSummary) error {
	payloadBytes, err := json.Marshal(protocol.MetricReportPayload{
		TS:              now.Unix(),
		SampleCount:     summary.SampleCount,
		OSInfo:          summary.OSInfo,
		CPUCores:        summary.CPUCores,
		CPUAvgPct:       summary.CPUAvgPct,
		CPUMaxPct:       summary.CPUMaxPct,
		CPUUserPct:      summary.CPUUserPct,
		CPUSysPct:       summary.CPUSysPct,
		CPUIOWaitPct:    summary.CPUIOWaitPct,
		CPUStealPct:     summary.CPUStealPct,
		CoreCPUPcts:     summary.CoreCPUPcts,
		MemAvgPct:       summary.MemAvgPct,
		MemMaxPct:       summary.MemMaxPct,
		MemCachedBytes:  summary.MemCachedBytes,
		MemBuffersBytes: summary.MemBuffersBytes,
		MemTotalBytes:   summary.MemTotalBytes,
		SwapUsedBytes:   summary.SwapUsedBytes,
		SwapTotalBytes:  summary.SwapTotalBytes,
		DiskAvgPct:      summary.DiskAvgPct,
		DiskMaxPct:      summary.DiskMaxPct,
		DiskTotalBytes:  summary.DiskTotalBytes,
		DiskReadRate:    summary.DiskReadRate,
		DiskWriteRate:   summary.DiskWriteRate,
		Load1Avg:        summary.Load1Avg,
		Load1Max:        summary.Load1Max,
		Load5:           summary.Load5,
		Load15:          summary.Load15,
		TasksRunning:    summary.TasksRunning,
		TasksTotal:      summary.TasksTotal,
		UptimeSec:       summary.UptimeSec,
		TempC:           summary.TempC,
		NetRxRate:       summary.NetRxRate,
		NetTxRate:       summary.NetTxRate,
		RawRxBytes:      summary.NetRxBytes,
		RawTxBytes:      summary.NetTxBytes,
	})
	if err != nil {
		return err
	}
	env := protocol.Envelope{
		Version: protocol.ProtocolVersion,
		Type:    protocol.MsgMetricReport,
		TS:      now.Unix(),
		Payload: payloadBytes,
	}
	_, err = client.PostReport(ctx, env)
	return err
}
