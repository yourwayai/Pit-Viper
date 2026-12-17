//go:build !lite

package collector

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
)

// SMARTFallbackCollector is the sole allowlisted unit for invoking a fixed smartctl binary path
// when native ioctl queries are unavailable on standard non-lite agents.
type SMARTFallbackCollector struct{}

// filterSmartDevices parses PITVIPER_SMART_DEVICES and keeps only safe, explicit
// /dev/... device paths so values can never be interpreted as smartctl flags.
func filterSmartDevices(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	})
	out := make([]string, 0, len(fields))
	for _, device := range fields {
		if len(device) <= len("/dev/") || !strings.HasPrefix(device, "/dev/") {
			continue
		}
		if strings.Contains(device, "..") {
			continue
		}
		out = append(out, device)
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

// CheckAll checks only explicitly configured devices and asks smartctl to leave standby
// disks asleep. The executable and flags are fixed; shell expansion is never used.
func (c *SMARTFallbackCollector) CheckAll(ctx context.Context) ([]DiskHealth, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	devices := filterSmartDevices(os.Getenv("PITVIPER_SMART_DEVICES"))
	out := make([]DiskHealth, 0, len(devices))
	for _, device := range devices {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		cmd := exec.CommandContext(ctx, "/usr/sbin/smartctl", "-n", "standby", "-a", "-j", device)
		b, err := cmd.Output()
		var data struct {
			Device struct {
				Model string `json:"model_name"`
			} `json:"model"`
			Smart struct {
				Passed *bool `json:"passed"`
			} `json:"smart_status"`
			Power struct {
				Hours uint64 `json:"hours"`
			} `json:"power_on_time"`
			Temp struct {
				Current int `json:"current"`
			} `json:"temperature"`
			Ata struct {
				Attributes []struct {
					Name  string `json:"name"`
					Value int    `json:"value"`
					Raw   struct {
						Value uint64 `json:"value"`
					} `json:"raw"`
				} `json:"table"`
			} `json:"ata_smart_attributes"`
			NVM struct {
				Percentage int `json:"percentage_used"`
			} `json:"nvme_smart_health_information_log"`
		}
		_ = json.Unmarshal(b, &data)
		if err != nil && len(b) == 0 {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			continue
		}
		d := DiskHealth{Device: device, Model: data.Device.Model, TemperatureC: data.Temp.Current, PowerOnHours: data.Power.Hours}
		if data.Smart.Passed == nil {
			d.StandbySkipped = true
		} else {
			d.Healthy = *data.Smart.Passed
		}
		if strings.Contains(strings.ToLower(device), "nvme") {
			d.WearLevelPct = data.NVM.Percentage
		}
		for _, a := range data.Ata.Attributes {
			if strings.EqualFold(a.Name, "Wear_Leveling_Count") || strings.EqualFold(a.Name, "Percent_Lifetime_Remain") {
				d.WearLevelPct = 100 - a.Value
				if d.WearLevelPct < 0 {
					d.WearLevelPct = 0
				}
				break
			}
		}
		out = append(out, d)
	}
	return out, nil
}
