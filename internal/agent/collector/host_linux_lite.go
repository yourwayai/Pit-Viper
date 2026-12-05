//go:build linux && lite

package collector

import (
	"context"
	"io"
	"os"
	"time"
)

// LiteHostCollector reads Linux /proc files directly with a reusable 8 KiB buffer.
type LiteHostCollector struct {
	buf [8192]byte
}

// NewHostCollector constructs the minimal Linux /proc host collector for agent-lite.
func NewHostCollector() *LiteHostCollector {
	return &LiteHostCollector{}
}

// Sample reads a read-only host snapshot into the reusable buffer.
func (c *LiteHostCollector) Sample(ctx context.Context) (HostSample, error) {
	if err := ctx.Err(); err != nil {
		return HostSample{}, err
	}

	// Verify /proc/loadavg readability in M0 skeleton; full /proc parsers land in M1.
	if _, err := c.readProcFile("/proc/loadavg"); err != nil {
		return HostSample{TS: time.Now()}, err
	}
	return HostSample{TS: time.Now()}, nil
}

func (c *LiteHostCollector) readProcFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	n, err := io.ReadFull(f, c.buf[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	return c.buf[:n], nil
}
