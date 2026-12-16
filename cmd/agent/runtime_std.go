//go:build !lite

package main

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/agent/aggregator"
	"github.com/yourwayai/Pit-Viper/internal/agent/collector"
	"github.com/yourwayai/Pit-Viper/internal/agent/transport"
	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

const agentFlavor = "standard"

var containerCollector collector.ContainerCollector = collector.NewSocketProxyContainerCollector()
var smartCollector collector.SMARTCollector = &collector.SMARTFallbackCollector{}
var smartCacheMu sync.Mutex
var smartCacheAt time.Time
var smartCache []collector.DiskHealth

func applyRuntimeTuning() {}

func sendSummary(ctx context.Context, client *transport.Client, now time.Time, summary aggregator.WindowSummary, probeRev int64) (*protocol.UpdateProbesPayload, error) {
	containers, _ := containerCollector.Collect(ctx)
	smartCacheMu.Lock()
	if time.Since(smartCacheAt) >= 6*time.Hour {
		if found, err := smartCollector.CheckAll(ctx); err == nil {
			smartCache, smartCacheAt = found, time.Now()
		}
	}
	disks := append([]collector.DiskHealth(nil), smartCache...)
	smartCacheMu.Unlock()
	containerMetrics := make([]protocol.ContainerMetric, 0, len(containers))
	for _, c := range containers {
		containerMetrics = append(containerMetrics, protocol.ContainerMetric{ID: c.ID, Name: c.Name, State: c.State, CPUPct: c.CPUPct, MemPct: c.MemPct})
	}
	diskMetrics := make([]protocol.DiskSMARTMetric, 0, len(disks))
	for _, d := range disks {
		diskMetrics = append(diskMetrics, protocol.DiskSMARTMetric{Device: d.Device, Model: d.Model, Healthy: d.Healthy, TemperatureC: d.TemperatureC, PowerOnHours: d.PowerOnHours, WearLevelPct: d.WearLevelPct, StandbySkipped: d.StandbySkipped})
	}
	payloadBytes, err := json.Marshal(protocol.MetricReportPayload{
		TS:              now.Unix(),
		SampleCount:     summary.SampleCount,
		ProbeRevision:   probeRev,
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
		Containers:      containerMetrics,
		DiskSMART:       diskMetrics,
	})
	if err != nil {
		return nil, err
	}
	env := protocol.Envelope{
		Version: protocol.ProtocolVersion,
		Type:    protocol.MsgMetricReport,
		TS:      now.Unix(),
		Payload: payloadBytes,
	}
	resp, err := client.PostReport(ctx, env)
	if err != nil {
		return nil, err
	}
	return extractCommandProbeUpdate(resp.Commands), nil
}

func sendProbeResults(ctx context.Context, client *transport.Client, now time.Time, results []protocol.ProbeResultItem) (*protocol.UpdateProbesPayload, error) {
	if len(results) == 0 {
		return nil, nil
	}
	payloadBytes, err := json.Marshal(protocol.ProbeResultBatchPayload{Results: results})
	if err != nil {
		return nil, err
	}
	env := protocol.Envelope{
		Version: protocol.ProtocolVersion,
		Type:    protocol.MsgProbeResult,
		TS:      now.Unix(),
		Payload: payloadBytes,
	}
	resp, err := client.PostReport(ctx, env)
	if err != nil {
		return nil, err
	}
	return extractCommandProbeUpdate(resp.Commands), nil
}

func extractCommandProbeUpdate(commands []protocol.DownlinkCommand) *protocol.UpdateProbesPayload {
	for _, cmd := range commands {
		if cmd.Type != protocol.CmdUpdateProbes {
			continue
		}
		var p protocol.UpdateProbesPayload
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			continue
		}
		if err := p.ValidateAndClamp(); err != nil {
			continue
		}
		return &p
	}
	return nil
}
