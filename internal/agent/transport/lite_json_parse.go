//go:build lite

package transport

import (
	"strconv"
	"strings"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

// extractUpdateProbes parses a FallbackReportResponse JSON body without encoding/json or reflection,
// returning the first valid update_probes command payload if present.
func extractUpdateProbes(body []byte) (*protocol.UpdateProbesPayload, bool) {
	s := string(body)
	idx := strings.Index(s, `"update_probes"`)
	if idx < 0 {
		return nil, false
	}

	// Narrow down to the enclosing command object or payload object after "update_probes".
	rest := s[idx:]
	pIdx := strings.Index(rest, `"payload"`)
	if pIdx < 0 {
		return nil, false
	}
	rest = rest[pIdx:]
	braceStart := strings.IndexByte(rest, '{')
	if braceStart < 0 {
		return nil, false
	}
	payloadObj, ok := extractBalancedBraces(rest[braceStart:])
	if !ok {
		return nil, false
	}

	var out protocol.UpdateProbesPayload
	if rev, ok := extractInt64Field(payloadObj, "revision"); ok {
		out.Revision = rev
	}

	if arrIdx := strings.Index(payloadObj, `"probes"`); arrIdx >= 0 {
		afterProbes := payloadObj[arrIdx:]
		if bOpen := strings.IndexByte(afterProbes, '['); bOpen >= 0 {
			if arrStr, ok := extractBalancedBrackets(afterProbes[bOpen:]); ok {
				out.Probes = parseProbeTargetsArray(arrStr)
			}
		}
	}

	if err := out.ValidateAndClamp(); err != nil {
		return nil, false
	}
	return &out, true
}

func parseProbeTargetsArray(arr string) []protocol.ProbeTarget {
	var out []protocol.ProbeTarget
	i := 0
	for i < len(arr) {
		rel := strings.IndexByte(arr[i:], '{')
		if rel < 0 {
			break
		}
		start := i + rel
		obj, ok := extractBalancedBraces(arr[start:])
		if !ok {
			break
		}
		i = start + len(obj)

		var t protocol.ProbeTarget
		t.ID, _ = extractStringField(obj, "id")
		t.Kind, _ = extractStringField(obj, "kind")
		t.Target, _ = extractStringField(obj, "target")
		if iv, ok := extractInt64Field(obj, "interval_sec"); ok {
			t.IntervalSec = int(iv)
		}
		if to, ok := extractInt64Field(obj, "timeout_ms"); ok {
			t.TimeoutMS = int(to)
		}
		if t.ID != "" && t.Kind != "" && t.Target != "" {
			out = append(out, t)
		}
		if len(out) >= protocol.MaxProbesPerNode {
			break
		}
	}
	return out
}

func extractBalancedBraces(s string) (string, bool) {
	return extractBalanced(s, '{', '}')
}

func extractBalancedBrackets(s string) (string, bool) {
	return extractBalanced(s, '[', ']')
}

func extractBalanced(s string, openCh, closeCh byte) (string, bool) {
	if len(s) == 0 || s[0] != openCh {
		return "", false
	}
	depth := 0
	inString := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c == openCh {
			depth++
		} else if c == closeCh {
			depth--
			if depth == 0 {
				return s[:i+1], true
			}
		}
	}
	return "", false
}

func extractStringField(obj, key string) (string, bool) {
	pos, ok := findJSONKeyValueStart(obj, key)
	if !ok || pos >= len(obj) || obj[pos] != '"' {
		return "", false
	}
	pos++
	var b strings.Builder
	escaped := false
	for i := pos; i < len(obj); i++ {
		c := obj[i]
		if escaped {
			switch c {
			case '"', '\\', '/':
				b.WriteByte(c)
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(c)
			}
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			return b.String(), true
		}
		b.WriteByte(c)
	}
	return "", false
}

func extractInt64Field(obj, key string) (int64, bool) {
	pos, ok := findJSONKeyValueStart(obj, key)
	if !ok || pos >= len(obj) {
		return 0, false
	}
	end := pos
	if obj[end] == '-' {
		end++
	}
	for end < len(obj) && obj[end] >= '0' && obj[end] <= '9' {
		end++
	}
	if end == pos {
		return 0, false
	}
	v, err := strconv.ParseInt(obj[pos:end], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func findJSONKeyValueStart(obj, key string) (int, bool) {
	needle := `"` + key + `"`
	inString := false
	escaped := false
	for i := 0; i < len(obj); i++ {
		c := obj[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			if strings.HasPrefix(obj[i:], needle) {
				j := i + len(needle)
				for j < len(obj) && (obj[j] == ' ' || obj[j] == '\t' || obj[j] == '\r' || obj[j] == '\n') {
					j++
				}
				if j < len(obj) && obj[j] == ':' {
					j++
					for j < len(obj) && (obj[j] == ' ' || obj[j] == '\t' || obj[j] == '\r' || obj[j] == '\n') {
						j++
					}
					return j, true
				}
			}
			inString = true
		}
	}
	return 0, false
}
