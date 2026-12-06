package collector

import (
	"context"
	"sync"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

const maxConcurrentProbes = 4

// ProbeScheduler manages assigned read-only probes, enforcing protocol limits and per-probe intervals.
type ProbeScheduler struct {
	mu       sync.Mutex
	revision int64
	targets  []protocol.ProbeTarget
	lastRun  map[string]time.Time
	runner   ProbeRunner
}

// NewProbeScheduler creates a scheduler backed by runner.
func NewProbeScheduler(runner ProbeRunner) *ProbeScheduler {
	if runner == nil {
		runner = NewProbeRunner()
	}
	return &ProbeScheduler{
		lastRun: make(map[string]time.Time),
		runner:  runner,
	}
}

// Revision returns the currently applied probe whitelist revision.
func (s *ProbeScheduler) Revision() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revision
}

// ApplyUpdate validates, clamps, and stores the server-pushed probe whitelist.
func (s *ProbeScheduler) ApplyUpdate(payload protocol.UpdateProbesPayload) error {
	if err := payload.ValidateAndClamp(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revision = payload.Revision
	s.targets = append([]protocol.ProbeTarget(nil), payload.Probes...)

	active := make(map[string]bool, len(payload.Probes))
	for _, p := range payload.Probes {
		active[p.ID] = true
	}
	for id := range s.lastRun {
		if !active[id] {
			delete(s.lastRun, id)
		}
	}
	return nil
}

// RunDue executes any probes whose interval has elapsed as of now and returns their results.
func (s *ProbeScheduler) RunDue(ctx context.Context, now time.Time) []ProbeResult {
	s.mu.Lock()
	if len(s.targets) == 0 {
		s.mu.Unlock()
		return nil
	}
	var due []protocol.ProbeTarget
	for _, t := range s.targets {
		interval := time.Duration(max(protocol.MinProbeIntervalSec, t.IntervalSec)) * time.Second
		if prev, ok := s.lastRun[t.ID]; !ok || now.Sub(prev) >= interval {
			due = append(due, t)
			s.lastRun[t.ID] = now
		}
	}
	s.mu.Unlock()

	if len(due) == 0 {
		return nil
	}

	results := make([]ProbeResult, 0, len(due))
	var resMu sync.Mutex
	sem := make(chan struct{}, maxConcurrentProbes)
	var wg sync.WaitGroup

	for _, target := range due {
		wg.Add(1)
		go func(t protocol.ProbeTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			res, err := s.runner.Run(ctx, t)
			if err != nil {
				return
			}
			resMu.Lock()
			results = append(results, res)
			resMu.Unlock()
		}(target)
	}
	wg.Wait()
	return results
}
