//go:build !lite

package protocol

import (
	"errors"
	"testing"
	"time"
)

func TestDownlinkWhitelist(t *testing.T) {
	now := time.Unix(1764932400, 0)

	for _, cmd := range []string{CmdPing, CmdSetStream, CmdUpdateProbes} {
		if !IsAllowedDownlinkCommand(cmd) {
			t.Fatalf("expected %q to be allowed", cmd)
		}
		if _, err := NewDownlinkCommand(cmd, nil, now); err != nil {
			t.Fatalf("unexpected error for %q: %v", cmd, err)
		}
	}

	for _, disallowed := range []string{"exec", "shell", "pty", "upload", "self_update", ""} {
		if IsAllowedDownlinkCommand(disallowed) {
			t.Fatalf("expected %q to be disallowed", disallowed)
		}
		_, err := NewDownlinkCommand(disallowed, nil, now)
		if !errors.Is(err, ErrDisallowedCommand) {
			t.Fatalf("expected ErrDisallowedCommand for %q, got %v", disallowed, err)
		}
	}
}

func TestClampingBounds(t *testing.T) {
	stream := SetStreamPayload{Enabled: true, IntervalMS: 100, TTLSec: 999}
	stream.Clamp()
	if stream.IntervalMS != MinStreamIntervalMS {
		t.Fatalf("expected IntervalMS=%d, got %d", MinStreamIntervalMS, stream.IntervalMS)
	}
	if stream.TTLSec != MaxStreamTTLSec {
		t.Fatalf("expected TTLSec=%d, got %d", MaxStreamTTLSec, stream.TTLSec)
	}

	probes := UpdateProbesPayload{
		Revision: 1,
		Probes: []ProbeTarget{
			{ID: "p1", Kind: "http", Target: "https://example.com", IntervalSec: 5},
		},
	}
	if err := probes.ValidateAndClamp(); err != nil {
		t.Fatalf("unexpected validate error: %v", err)
	}
	if probes.Probes[0].IntervalSec != MinProbeIntervalSec {
		t.Fatalf("expected IntervalSec=%d, got %d", MinProbeIntervalSec, probes.Probes[0].IntervalSec)
	}

	tooMany := UpdateProbesPayload{Probes: make([]ProbeTarget, MaxProbesPerNode+1)}
	if err := tooMany.ValidateAndClamp(); !errors.Is(err, ErrInvalidProbeConfig) {
		t.Fatalf("expected ErrInvalidProbeConfig for >32 probes, got %v", err)
	}
}
