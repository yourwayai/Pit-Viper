//go:build !lite

package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ContainerSnapshot holds a read-only point-in-time container status summary.
type ContainerSnapshot struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	State  string  `json:"state"`
	CPUPct float64 `json:"cpu_pct"`
	MemPct float64 `json:"mem_pct"`
}

// ContainerCollector queries read-only Docker/Podman stats via an isolated socket proxy.
type ContainerCollector interface {
	Collect(ctx context.Context) ([]ContainerSnapshot, error)
}

// SocketProxyContainerCollector talks only to an explicitly configured read-only
// Docker-compatible socket proxy. It lists running containers and requests one-shot stats.
type SocketProxyContainerCollector struct {
	client  *http.Client
	baseURL string
}

func NewSocketProxyContainerCollector() *SocketProxyContainerCollector {
	base := strings.TrimRight(os.Getenv("PITVIPER_CONTAINER_PROXY_URL"), "/")
	return &SocketProxyContainerCollector{baseURL: base, client: &http.Client{Timeout: 5 * time.Second}}
}

func (c *SocketProxyContainerCollector) Collect(ctx context.Context) ([]ContainerSnapshot, error) {
	if c.baseURL == "" {
		return nil, nil
	}
	var containers []struct {
		ID    string   `json:"Id"`
		Names []string `json:"Names"`
		State string   `json:"State"`
	}
	if err := c.getJSON(ctx, "/containers/json?all=0", &containers); err != nil {
		return nil, err
	}
	if len(containers) > 128 {
		containers = containers[:128]
	}
	out := make([]ContainerSnapshot, 0, len(containers))
	for _, item := range containers {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if item.ID == "" {
			continue
		}
		var stats struct {
			CPUStats struct {
				CPUUsage struct {
					Total  uint64   `json:"total_usage"`
					PerCPU []uint64 `json:"percpu_usage"`
				} `json:"cpu_usage"`
				System uint64 `json:"system_cpu_usage"`
				Online int    `json:"online_cpus"`
			} `json:"cpu_stats"`
			PreCPUStats struct {
				CPUUsage struct {
					Total uint64 `json:"total_usage"`
				} `json:"cpu_usage"`
				System uint64 `json:"system_cpu_usage"`
			} `json:"precpu_stats"`
			Memory struct {
				Usage uint64 `json:"usage"`
				Limit uint64 `json:"limit"`
			} `json:"memory_stats"`
		}
		if err := c.getJSON(ctx, "/containers/"+url.PathEscape(item.ID)+"/stats?stream=false&one-shot=true", &stats); err != nil {
			continue
		}
		cpu := 0.0
		var deltaCPU, deltaSys uint64
		if stats.CPUStats.CPUUsage.Total >= stats.PreCPUStats.CPUUsage.Total {
			deltaCPU = stats.CPUStats.CPUUsage.Total - stats.PreCPUStats.CPUUsage.Total
		}
		if stats.CPUStats.System >= stats.PreCPUStats.System {
			deltaSys = stats.CPUStats.System - stats.PreCPUStats.System
		}
		cores := stats.CPUStats.Online
		if cores <= 0 {
			cores = len(stats.CPUStats.CPUUsage.PerCPU)
		}
		if deltaSys > 0 && cores > 0 {
			cpu = float64(deltaCPU) * float64(cores) / float64(deltaSys) * 100
		}
		mem := 0.0
		if stats.Memory.Limit > 0 {
			mem = float64(stats.Memory.Usage) * 100 / float64(stats.Memory.Limit)
		}
		name := item.ID[:min(12, len(item.ID))]
		if len(item.Names) > 0 {
			name = strings.TrimPrefix(item.Names[0], "/")
		}
		out = append(out, ContainerSnapshot{ID: item.ID, Name: name, State: item.State, CPUPct: cpu, MemPct: mem})
	}
	return out, nil
}

func (c *SocketProxyContainerCollector) getJSON(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("container proxy returned %s", resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(dst)
}
