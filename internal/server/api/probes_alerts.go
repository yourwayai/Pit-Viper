package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
	"github.com/yourwayai/Pit-Viper/internal/server/alert"
	"github.com/yourwayai/Pit-Viper/internal/server/storage"
)

type createProbeRequest struct {
	NodeID      string `json:"node_id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Target      string `json:"target"`
	IntervalSec int    `json:"interval_sec"`
	TimeoutMS   int    `json:"timeout_ms"`
}

type patchProbeRequest struct {
	Name        *string `json:"name"`
	Kind        *string `json:"kind"`
	Target      *string `json:"target"`
	IntervalSec *int    `json:"interval_sec"`
	TimeoutMS   *int    `json:"timeout_ms"`
}

type createAlertChannelRequest struct {
	Name    string          `json:"name"`
	Kind    string          `json:"kind"`
	Enabled *bool           `json:"enabled"`
	Config  json.RawMessage `json:"config"`
}

type patchAlertChannelRequest struct {
	Name    *string         `json:"name"`
	Enabled *bool           `json:"enabled"`
	Config  json.RawMessage `json:"config"`
}

type maskedAlertChannelView struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Kind      string         `json:"kind"`
	Enabled   bool           `json:"enabled"`
	Config    map[string]any `json:"config"`
	CreatedTS int64          `json:"created_ts"`
}

type createAlertRuleRequest struct {
	NodeID      *string `json:"node_id"`
	Metric      string  `json:"metric"`
	Threshold   float64 `json:"threshold"`
	DurationSec *int    `json:"duration_sec"`
	CooldownSec *int    `json:"cooldown_sec"`
	Enabled     *bool   `json:"enabled"`
}

type patchAlertRuleRequest struct {
	NodeID      *string  `json:"node_id"`
	Metric      *string  `json:"metric"`
	Threshold   *float64 `json:"threshold"`
	DurationSec *int     `json:"duration_sec"`
	CooldownSec *int     `json:"cooldown_sec"`
	Enabled     *bool    `json:"enabled"`
}

func (s *server) handleSystemBackup(w http.ResponseWriter, r *http.Request) {
	if s.opts.Store == nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "storage not configured")
		return
	}
	backupPath, err := s.opts.Store.BackupToTempFile(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to create hot backup")
		return
	}
	defer func() { _ = os.Remove(backupPath) }()

	f, err := os.Open(backupPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to open backup file")
		return
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to stat backup file")
		return
	}

	filename := fmt.Sprintf("pit-viper-backup-%s.db", s.now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func isValidProbeKind(kind string) bool {
	switch kind {
	case "icmp", "tcp", "http", "https":
		return true
	default:
		return false
	}
}

func (s *server) handleListProbes(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	probes, err := s.opts.Store.ListProbes(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to list probes")
		return
	}
	if probes == nil {
		probes = []storage.ProbeSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"probes": probes})
}

func (s *server) handleCreateProbe(w http.ResponseWriter, r *http.Request) {
	var req createProbeRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.Name = strings.TrimSpace(req.Name)
	req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
	req.Target = strings.TrimSpace(req.Target)

	if req.NodeID == "" || req.Name == "" || req.Target == "" {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "node_id, name, and target are required")
		return
	}
	if !isValidProbeKind(req.Kind) {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "kind must be icmp, tcp, http, or https")
		return
	}
	if req.IntervalSec == 0 {
		req.IntervalSec = 60
	}
	if req.IntervalSec < protocol.MinProbeIntervalSec {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("interval_sec must be >= %d", protocol.MinProbeIntervalSec))
		return
	}
	if req.TimeoutMS <= 0 {
		req.TimeoutMS = 5000
	}

	suffix, err := randomHex(6)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to generate probe id")
		return
	}

	created, err := s.opts.Store.CreateProbe(r.Context(), storage.ProbeRecord{
		ID:          "prb_" + suffix,
		NodeID:      req.NodeID,
		Name:        req.Name,
		Kind:        req.Kind,
		Target:      req.Target,
		IntervalSec: req.IntervalSec,
		TimeoutMS:   req.TimeoutMS,
	})
	if errors.Is(err, storage.ErrNodeNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "node not found")
		return
	}
	if errors.Is(err, storage.ErrProbeLimitExceeded) {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("node reached max %d probes", protocol.MaxProbesPerNode))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to create probe")
		return
	}
	s.invalidatePublicCache()
	writeJSON(w, http.StatusCreated, created)
}

func (s *server) handlePatchProbe(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.opts.Store.GetProbeByID(r.Context(), id)
	if errors.Is(err, storage.ErrProbeNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "probe not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load probe")
		return
	}

	var req patchProbeRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}
	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed == "" {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "name cannot be empty")
			return
		}
		rec.Name = trimmed
	}
	if req.Kind != nil {
		kind := strings.ToLower(strings.TrimSpace(*req.Kind))
		if !isValidProbeKind(kind) {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "kind must be icmp, tcp, http, or https")
			return
		}
		rec.Kind = kind
	}
	if req.Target != nil {
		trimmed := strings.TrimSpace(*req.Target)
		if trimmed == "" {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "target cannot be empty")
			return
		}
		rec.Target = trimmed
	}
	if req.IntervalSec != nil {
		if *req.IntervalSec < protocol.MinProbeIntervalSec {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("interval_sec must be >= %d", protocol.MinProbeIntervalSec))
			return
		}
		rec.IntervalSec = *req.IntervalSec
	}
	if req.TimeoutMS != nil {
		rec.TimeoutMS = *req.TimeoutMS
	}

	updated, err := s.opts.Store.UpdateProbe(r.Context(), rec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to update probe")
		return
	}
	s.invalidatePublicCache()
	writeJSON(w, http.StatusOK, updated)
}

func (s *server) handleDeleteProbe(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.opts.Store.DeleteProbe(r.Context(), id)
	if errors.Is(err, storage.ErrProbeNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "probe not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to delete probe")
		return
	}
	s.invalidatePublicCache()
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleProbeResults(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.opts.Store.GetProbeByID(r.Context(), id); errors.Is(err, storage.ErrProbeNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "probe not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load probe")
		return
	}

	now := s.now().Unix()
	toTS := now
	fromTS := now - 3600
	if raw := r.URL.Query().Get("from"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil {
			fromTS = v
		}
	}
	if raw := r.URL.Query().Get("to"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil {
			toTS = v
		}
	}

	results, err := s.opts.Store.QueryProbeResults(r.Context(), id, fromTS, toTS)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to query probe results")
		return
	}
	if results == nil {
		results = []storage.ProbeResultRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"probe_id": id, "results": results})
}

func (s *server) maskChannelView(ch storage.AlertChannelRecord) (maskedAlertChannelView, error) {
	plain, err := s.opts.Cipher.Open(ch.ConfigEnc, []byte("alert_channel:"+ch.ID))
	if err != nil {
		return maskedAlertChannelView{}, err
	}
	return maskedAlertChannelView{
		ID:        ch.ID,
		Name:      ch.Name,
		Kind:      ch.Kind,
		Enabled:   ch.Enabled,
		Config:    alert.MaskChannelConfig(ch.Kind, plain),
		CreatedTS: ch.CreatedTS,
	}, nil
}

func (s *server) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	if s.opts.Cipher == nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "encryption cipher not configured")
		return
	}
	rows, err := s.opts.Store.ListAlertChannels(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to list alert channels")
		return
	}
	views := make([]maskedAlertChannelView, 0, len(rows))
	for _, ch := range rows {
		v, err := s.maskChannelView(ch)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to decrypt alert channel")
			return
		}
		views = append(views, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": views})
}

func (s *server) handleCreateAlertChannel(w http.ResponseWriter, r *http.Request) {
	if s.opts.Cipher == nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "encryption cipher not configured")
		return
	}
	var req createAlertChannelRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
	if req.Name == "" || !alert.IsSupportedChannelKind(req.Kind) {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "name and valid kind (webhook|telegram) are required")
		return
	}
	normCfg, err := alert.ValidateChannelConfig(req.Kind, req.Config)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		return
	}

	suffix, err := randomHex(6)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to generate channel id")
		return
	}
	chID := "ch_" + suffix
	enc, err := s.opts.Cipher.Seal(normCfg, []byte("alert_channel:"+chID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to encrypt channel config")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	rec := storage.AlertChannelRecord{
		ID:        chID,
		Name:      req.Name,
		Kind:      req.Kind,
		ConfigEnc: enc,
		Enabled:   enabled,
		CreatedTS: s.now().Unix(),
	}
	if err := s.opts.Store.UpsertAlertChannel(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to save alert channel")
		return
	}
	view, _ := s.maskChannelView(rec)
	writeJSON(w, http.StatusCreated, view)
}

func (s *server) handlePatchAlertChannel(w http.ResponseWriter, r *http.Request) {
	if s.opts.Cipher == nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "encryption cipher not configured")
		return
	}
	id := r.PathValue("id")
	rec, err := s.opts.Store.GetAlertChannel(r.Context(), id)
	if errors.Is(err, storage.ErrAlertChannelNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "alert channel not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load alert channel")
		return
	}

	var req patchAlertChannelRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}
	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed == "" {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "name cannot be empty")
			return
		}
		rec.Name = trimmed
	}
	if req.Enabled != nil {
		rec.Enabled = *req.Enabled
	}
	if len(req.Config) > 0 {
		existingPlain, err := s.opts.Cipher.Open(rec.ConfigEnc, []byte("alert_channel:"+rec.ID))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to decrypt existing channel config")
			return
		}
		merged, err := alert.MergeChannelConfigForPatch(rec.Kind, existingPlain, req.Config)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
			return
		}
		enc, err := s.opts.Cipher.Seal(merged, []byte("alert_channel:"+rec.ID))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to encrypt channel config")
			return
		}
		rec.ConfigEnc = enc
	}

	if err := s.opts.Store.UpsertAlertChannel(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to update alert channel")
		return
	}
	view, _ := s.maskChannelView(rec)
	writeJSON(w, http.StatusOK, view)
}

func (s *server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.opts.Store.DeleteAlertChannel(r.Context(), id)
	if errors.Is(err, storage.ErrAlertChannelNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "alert channel not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to delete alert channel")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	if s.opts.Cipher == nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "encryption cipher not configured")
		return
	}
	id := r.PathValue("id")
	rec, err := s.opts.Store.GetAlertChannel(r.Context(), id)
	if errors.Is(err, storage.ErrAlertChannelNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "alert channel not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load alert channel")
		return
	}
	plain, err := s.opts.Cipher.Open(rec.ConfigEnc, []byte("alert_channel:"+rec.ID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to decrypt channel config")
		return
	}
	err = s.alertDispatcher.Send(r.Context(), rec.Kind, plain, alert.NotificationPayload{
		Event:   "test",
		Message: fmt.Sprintf("Test notification from Pit-Viper channel %q", rec.Name),
		TS:      s.now().Unix(),
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, "DELIVERY_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

func (s *server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.opts.Store.ListAlertRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to list alert rules")
		return
	}
	if rules == nil {
		rules = []storage.AlertRuleRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *server) handleCreateAlertRule(w http.ResponseWriter, r *http.Request) {
	var req createAlertRuleRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}
	req.Metric = strings.ToLower(strings.TrimSpace(req.Metric))
	if !alert.IsSupportedMetric(req.Metric) {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "unsupported alert metric")
		return
	}

	var nodeID *string
	if req.NodeID != nil && strings.TrimSpace(*req.NodeID) != "" {
		trimmed := strings.TrimSpace(*req.NodeID)
		if _, err := s.opts.Store.GetNodeByID(r.Context(), trimmed); errors.Is(err, storage.ErrNodeNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "node not found")
			return
		} else if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to look up node")
			return
		}
		nodeID = &trimmed
	}

	durationSec := 60
	if req.DurationSec != nil {
		if *req.DurationSec < 0 {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "duration_sec must be >= 0")
			return
		}
		durationSec = *req.DurationSec
	}
	cooldownSec := 300
	if req.CooldownSec != nil {
		if *req.CooldownSec < 0 {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "cooldown_sec must be >= 0")
			return
		}
		cooldownSec = *req.CooldownSec
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	suffix, err := randomHex(6)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to generate rule id")
		return
	}
	rec := storage.AlertRuleRecord{
		ID:          "rule_" + suffix,
		NodeID:      nodeID,
		Metric:      req.Metric,
		Threshold:   req.Threshold,
		DurationSec: durationSec,
		CooldownSec: cooldownSec,
		Enabled:     enabled,
	}
	if err := s.opts.Store.UpsertAlertRule(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to save alert rule")
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func (s *server) handlePatchAlertRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.opts.Store.GetAlertRule(r.Context(), id)
	if errors.Is(err, storage.ErrAlertRuleNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "alert rule not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load alert rule")
		return
	}

	var req patchAlertRuleRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}
	if req.NodeID != nil {
		trimmed := strings.TrimSpace(*req.NodeID)
		if trimmed == "" {
			rec.NodeID = nil
		} else {
			if _, err := s.opts.Store.GetNodeByID(r.Context(), trimmed); errors.Is(err, storage.ErrNodeNotFound) {
				writeError(w, http.StatusNotFound, "NOT_FOUND", "node not found")
				return
			}
			rec.NodeID = &trimmed
		}
	}
	if req.Metric != nil {
		m := strings.ToLower(strings.TrimSpace(*req.Metric))
		if !alert.IsSupportedMetric(m) {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "unsupported alert metric")
			return
		}
		rec.Metric = m
	}
	if req.Threshold != nil {
		rec.Threshold = *req.Threshold
	}
	if req.DurationSec != nil {
		if *req.DurationSec < 0 {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "duration_sec must be >= 0")
			return
		}
		rec.DurationSec = *req.DurationSec
	}
	if req.CooldownSec != nil {
		if *req.CooldownSec < 0 {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "cooldown_sec must be >= 0")
			return
		}
		rec.CooldownSec = *req.CooldownSec
	}
	if req.Enabled != nil {
		rec.Enabled = *req.Enabled
	}

	if err := s.opts.Store.UpsertAlertRule(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to update alert rule")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.opts.Store.DeleteAlertRule(r.Context(), id)
	if errors.Is(err, storage.ErrAlertRuleNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "alert rule not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to delete alert rule")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleListAlertEvents(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	events, err := s.opts.Store.ListAlertEvents(r.Context(), nodeID, status, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to list alert events")
		return
	}
	if events == nil {
		events = []storage.AlertEventRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}
