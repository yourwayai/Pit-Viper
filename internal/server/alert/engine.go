package alert

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/server/crypto"
	"github.com/yourwayai/Pit-Viper/internal/server/storage"
)

type alertKey struct {
	ruleID string
	nodeID string
}

type alertPhase int

const (
	phaseNormal alertPhase = iota
	phasePending
	phaseFiring
)

type alertState struct {
	phase        alertPhase
	pendingSince time.Time
	lastNotified time.Time
}

// Engine evaluates alert rules against node telemetry and probe statuses with debounce, cooldown, and recovery.
type Engine struct {
	store      *storage.Store
	cipher     *crypto.Cipher
	dispatcher *Dispatcher

	mu       sync.Mutex
	hydrated bool
	states   map[alertKey]*alertState
}

// NewEngine creates an alert evaluation engine backed by SQLite storage and encrypted notification channels.
func NewEngine(store *storage.Store, cipher *crypto.Cipher, dispatcher *Dispatcher) *Engine {
	if dispatcher == nil {
		dispatcher = NewDispatcher()
	}
	return &Engine{
		store:      store,
		cipher:     cipher,
		dispatcher: dispatcher,
		states:     make(map[alertKey]*alertState),
	}
}

// EvaluateOnce runs a single pass of all enabled alert rules across matching nodes.
func (e *Engine) EvaluateOnce(ctx context.Context, now time.Time) error {
	if e.store == nil {
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.hydrated {
		openEvents, err := e.store.ListFiringAlertEvents(ctx)
		if err != nil {
			return err
		}
		for _, ev := range openEvents {
			k := alertKey{ruleID: ev.RuleID, nodeID: ev.NodeID}
			e.states[k] = &alertState{
				phase:        phaseFiring,
				lastNotified: time.Unix(ev.FiredTS, 0),
			}
		}
		e.hydrated = true
	}

	rules, err := e.store.ListAlertRules(ctx)
	if err != nil {
		return err
	}
	nodes, err := e.store.ListNodesWithLatest(ctx, now)
	if err != nil {
		return err
	}
	probes, err := e.store.ListProbes(ctx, "")
	if err != nil {
		return err
	}
	probesByNode := make(map[string][]storage.ProbeSummary)
	for _, p := range probes {
		probesByNode[p.NodeID] = append(probesByNode[p.NodeID], p)
	}

	activeKeys := make(map[alertKey]bool)
	var notifications []NotificationPayload

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		for _, node := range nodes {
			if rule.NodeID != nil && *rule.NodeID != "" && *rule.NodeID != node.ID {
				continue
			}
			key := alertKey{ruleID: rule.ID, nodeID: node.ID}
			activeKeys[key] = true

			st, ok := e.states[key]
			if !ok {
				st = &alertState{phase: phaseNormal}
				e.states[key] = st
			}

			triggered, val, msg := evaluateCondition(rule, node, probesByNode[node.ID], now)
			if triggered {
				switch st.phase {
				case phaseNormal:
					if rule.DurationSec <= 0 {
						e.fireAlert(ctx, rule, node, val, msg, now, st, &notifications)
					} else {
						st.phase = phasePending
						st.pendingSince = now
					}
				case phasePending:
					if now.Sub(st.pendingSince) >= time.Duration(rule.DurationSec)*time.Second {
						e.fireAlert(ctx, rule, node, val, msg, now, st, &notifications)
					}
				case phaseFiring:
					// Already firing; stay quiet until resolved to prevent spam.
				}
			} else {
				switch st.phase {
				case phasePending:
					st.phase = phaseNormal
				case phaseFiring:
					st.phase = phaseNormal
					if err := e.store.ResolveAlertEvents(ctx, rule.ID, node.ID, now.Unix()); err != nil {
						log.Printf("alert resolve persist error (%s/%s): %v", rule.ID, node.ID, err)
					}
					notifications = append(notifications, NotificationPayload{
						Event:     "resolved",
						RuleID:    rule.ID,
						NodeID:    node.ID,
						NodeName:  node.Name,
						Metric:    rule.Metric,
						Value:     val,
						Threshold: rule.Threshold,
						Message:   fmt.Sprintf("Recovered: %s (%s) returned to normal", node.Name, rule.Metric),
						TS:        now.Unix(),
					})
				}
			}
		}
	}

	for k := range e.states {
		if !activeKeys[k] {
			delete(e.states, k)
		}
	}

	if len(notifications) > 0 {
		e.dispatchAll(ctx, notifications)
	}
	return nil
}

func (e *Engine) fireAlert(
	ctx context.Context,
	rule storage.AlertRuleRecord,
	node storage.NodeSummary,
	val float64,
	msg string,
	now time.Time,
	st *alertState,
	out *[]NotificationPayload,
) {
	st.phase = phaseFiring
	evID := "ev_" + randomHex6()
	if err := e.store.InsertAlertEvent(ctx, storage.AlertEventRecord{
		ID:      evID,
		RuleID:  rule.ID,
		NodeID:  node.ID,
		Status:  "firing",
		Message: msg,
		FiredTS: now.Unix(),
	}); err != nil {
		log.Printf("alert fire persist error (%s/%s): %v", rule.ID, node.ID, err)
	}

	cooldown := time.Duration(max(0, rule.CooldownSec)) * time.Second
	if st.lastNotified.IsZero() || now.Sub(st.lastNotified) >= cooldown {
		st.lastNotified = now
		*out = append(*out, NotificationPayload{
			Event:     "firing",
			RuleID:    rule.ID,
			NodeID:    node.ID,
			NodeName:  node.Name,
			Metric:    rule.Metric,
			Value:     val,
			Threshold: rule.Threshold,
			Message:   msg,
			TS:        now.Unix(),
		})
	}
}

func (e *Engine) dispatchAll(ctx context.Context, payloads []NotificationPayload) {
	if e.cipher == nil {
		return
	}
	channels, err := e.store.ListAlertChannels(ctx)
	if err != nil {
		log.Printf("alert list channels error: %v", err)
		return
	}
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		plain, err := e.cipher.Open(ch.ConfigEnc, []byte("alert_channel:"+ch.ID))
		if err != nil {
			log.Printf("alert decrypt channel %s error: %v", ch.ID, err)
			continue
		}
		for _, p := range payloads {
			if err := e.dispatcher.Send(ctx, ch.Kind, plain, p); err != nil {
				log.Printf("alert dispatch (%s/%s) error: %v", ch.Kind, ch.Name, err)
			}
		}
	}
}

func evaluateCondition(
	rule storage.AlertRuleRecord,
	node storage.NodeSummary,
	probes []storage.ProbeSummary,
	now time.Time,
) (bool, float64, string) {
	switch rule.Metric {
	case MetricOffline:
		if node.LastSeenTS <= 0 {
			return false, 0, ""
		}
		elapsed := now.Unix() - node.LastSeenTS
		limit := int64(max(90, node.ReportIntervalSec*3))
		if rule.Threshold > 0 {
			limit = int64(rule.Threshold)
		}
		if elapsed > limit {
			return true, float64(elapsed), fmt.Sprintf("Node %s offline for %ds (threshold %ds)", node.Name, elapsed, limit)
		}
		return false, float64(elapsed), ""

	case MetricCPU:
		if node.LatestMetric == nil {
			return false, 0, ""
		}
		v := node.LatestMetric.CPUAvgPct
		if v >= rule.Threshold {
			return true, v, fmt.Sprintf("Node %s CPU %.1f%% >= %.1f%%", node.Name, v, rule.Threshold)
		}
		return false, v, ""

	case MetricMem:
		if node.LatestMetric == nil {
			return false, 0, ""
		}
		v := node.LatestMetric.MemAvgPct
		if v >= rule.Threshold {
			return true, v, fmt.Sprintf("Node %s Memory %.1f%% >= %.1f%%", node.Name, v, rule.Threshold)
		}
		return false, v, ""

	case MetricDisk:
		if node.LatestMetric == nil {
			return false, 0, ""
		}
		v := node.LatestMetric.DiskAvgPct
		if v >= rule.Threshold {
			return true, v, fmt.Sprintf("Node %s Disk %.1f%% >= %.1f%%", node.Name, v, rule.Threshold)
		}
		return false, v, ""

	case MetricTrafficQuotaPct:
		if node.TrafficUsedPct == nil {
			return false, 0, ""
		}
		v := *node.TrafficUsedPct
		if v >= rule.Threshold {
			return true, v, fmt.Sprintf("Node %s monthly traffic %.1f%% >= %.1f%%", node.Name, v, rule.Threshold)
		}
		return false, v, ""

	case MetricTLSExpireDays:
		var lowest *int
		var lowestName string
		for _, p := range probes {
			if p.LatestTLSExpireDays == nil {
				continue
			}
			if lowest == nil || *p.LatestTLSExpireDays < *lowest {
				v := *p.LatestTLSExpireDays
				lowest = &v
				lowestName = p.Name
			}
		}
		if lowest == nil {
			return false, 0, ""
		}
		if float64(*lowest) <= rule.Threshold {
			return true, float64(*lowest), fmt.Sprintf("TLS cert on %s (%s) expires in %d days (<= %.0f days)", node.Name, lowestName, *lowest, rule.Threshold)
		}
		return false, float64(*lowest), ""

	case MetricProbeDown:
		var failedNames []string
		for _, p := range probes {
			if p.LatestOK != nil && !*p.LatestOK {
				failedNames = append(failedNames, p.Name)
			}
		}
		if len(failedNames) > 0 {
			return true, float64(len(failedNames)), fmt.Sprintf("Probe(s) down on %s: %s", node.Name, failedNames[0])
		}
		return false, 0, ""

	default:
		return false, 0, ""
	}
}

func randomHex6() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
