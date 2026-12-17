//go:build !lite

package collector

import (
	"context"
	"os"
	"testing"
)

func TestFilterSmartDevices(t *testing.T) {
	raw := "sda,-x,--all,/dev/sda,../etc/passwd,/dev/nvme0, /dev/../etc/passwd, /dev/sdb "
	got := filterSmartDevices(raw)
	want := []string{"/dev/sda", "/dev/nvme0", "/dev/sdb"}
	if len(got) != len(want) {
		t.Fatalf("filterSmartDevices() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("filterSmartDevices()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if got := filterSmartDevices(""); len(got) != 0 {
		t.Fatalf("expected empty result, got %v", got)
	}
	many := ""
	for i := 0; i < 40; i++ {
		many += "/dev/d" + string(rune('a'+i%26)) + ","
	}
	if got := filterSmartDevices(many); len(got) != 32 {
		t.Fatalf("expected device list capped at 32, got %d", len(got))
	}
}

func TestSMARTFallbackCollectorEmptyAndCancelled(t *testing.T) {
	t.Setenv("PITVIPER_SMART_DEVICES", "")
	c := &SMARTFallbackCollector{}
	out, err := c.CheckAll(context.Background())
	if err != nil {
		t.Fatalf("CheckAll with no devices: %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("expected no disks, got %+v", out)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.CheckAll(ctx); err == nil {
		t.Fatal("expected context cancellation error")
	}
}

func TestSMARTFallbackCollectorSkipsUnavailableSmartctl(t *testing.T) {
	// On hosts without /usr/sbin/smartctl the collector must skip the device
	// instead of returning a hard error, so the agent keeps reporting metrics.
	if _, err := os.Stat("/usr/sbin/smartctl"); err == nil {
		t.Skip("/usr/sbin/smartctl exists on this host; skip missing-binary behavior test")
	}
	t.Setenv("PITVIPER_SMART_DEVICES", "/dev/nonexistent-device")
	c := &SMARTFallbackCollector{}
	out, err := c.CheckAll(context.Background())
	if err != nil {
		t.Fatalf("CheckAll should skip unavailable smartctl, got error: %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("expected device to be skipped, got %+v", out)
	}
}
