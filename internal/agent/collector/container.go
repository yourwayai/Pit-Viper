//go:build !lite

package collector

import "context"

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
