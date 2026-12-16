package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
	"github.com/yourwayai/Pit-Viper/internal/server/storage"
)

type createNodeRequest struct {
	Name              string `json:"name"`
	ReportIntervalSec int    `json:"report_interval_sec"`
	BillingResetDay   int    `json:"billing_reset_day"`
	BillingMode       string `json:"billing_mode"`
	TrafficQuotaBytes int64  `json:"traffic_quota_bytes"`
	PublicEnabled     bool   `json:"public_enabled"`
	PublicAlias       string `json:"public_alias"`
	PublicRegion      string `json:"public_region"`
}

type patchNodeRequest struct {
	Name              *string `json:"name"`
	ReportIntervalSec *int    `json:"report_interval_sec"`
	BillingResetDay   *int    `json:"billing_reset_day"`
	BillingMode       *string `json:"billing_mode"`
	TrafficQuotaBytes *int64  `json:"traffic_quota_bytes"`
	PublicEnabled     *bool   `json:"public_enabled"`
	PublicAlias       *string `json:"public_alias"`
	PublicRegion      *string `json:"public_region"`
}

type patchPublicConfigRequest struct {
	Enabled      *bool   `json:"enabled"`
	SiteTitle    *string `json:"site_title"`
	Announcement *string `json:"announcement"`
	Theme        *string `json:"theme"`
}

func (s *server) handleAgentReport(w http.ResponseWriter, r *http.Request) {
	if s.opts.Store == nil || s.opts.Cipher == nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "agent ingest not configured")
		return
	}

	nodeID := strings.TrimSpace(r.Header.Get(protocol.HeaderNodeID))
	tsStr := strings.TrimSpace(r.Header.Get(protocol.HeaderTimestamp))
	nonce := strings.TrimSpace(r.Header.Get(protocol.HeaderNonce))
	sig := strings.TrimSpace(r.Header.Get(protocol.HeaderSignature))
	if nodeID == "" || tsStr == "" || nonce == "" || sig == "" {
		writeError(w, http.StatusUnauthorized, "SIGNATURE_INVALID", "missing authentication headers")
		return
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "SIGNATURE_INVALID", "invalid timestamp header")
		return
	}
	now := s.now()
	if err := protocol.ValidateTimestamp(ts, now); err != nil {
		writeError(w, http.StatusUnauthorized, "SIGNATURE_INVALID", err.Error())
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, protocol.MaxAgentPayloadBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "failed to read body")
		return
	}
	if len(body) > protocol.MaxAgentPayloadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "agent payload exceeds 1 MiB")
		return
	}

	node, err := s.opts.Store.GetNodeByID(r.Context(), nodeID)
	if errors.Is(err, storage.ErrNodeNotFound) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "unknown node")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to look up node")
		return
	}

	secret, err := s.opts.Cipher.Open(node.AgentSecretEnc, []byte("node:"+node.ID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to decrypt node secret")
		return
	}

	canonical := protocol.CanonicalString(r.Method, r.URL.Path, nodeID, ts, nonce, body)
	if err := protocol.VerifySignature(secret, canonical, sig); err != nil {
		writeError(w, http.StatusUnauthorized, "SIGNATURE_INVALID", "hmac verification failed")
		return
	}

	if err := s.nonceStore.CheckAndRecord(nodeID, nonce, now); err != nil {
		if errors.Is(err, protocol.ErrReplayDetected) {
			writeError(w, http.StatusConflict, "REPLAY_DETECTED", "nonce replay detected")
			return
		}
		writeError(w, http.StatusUnauthorized, "SIGNATURE_INVALID", err.Error())
		return
	}

	var env protocol.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid envelope json")
		return
	}

	switch env.Type {
	case protocol.MsgHello:
		cmds := s.pendingProbeCommands(r.Context(), node.ID, node.ProbeRevision, 0, now)
		writeJSON(w, http.StatusOK, protocol.FallbackReportResponse{Accepted: true, Commands: cmds})
		return
	case protocol.MsgMetricReport:
		var report protocol.MetricReportPayload
		if err := json.Unmarshal(env.Payload, &report); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid metric_report payload")
			return
		}
		reportTS := report.TS
		if reportTS <= 0 {
			reportTS = env.TS
		}
		if reportTS <= 0 {
			reportTS = now.Unix()
		}
		err := s.opts.Store.SubmitMetric(r.Context(), storage.MetricPoint{
			NodeID:         node.ID,
			TS:             reportTS,
			OSInfo:         report.OSInfo,
			CPUCores:       report.CPUCores,
			CPUAvgPct:      report.CPUAvgPct,
			CPUMaxPct:      report.CPUMaxPct,
			MemAvgPct:      report.MemAvgPct,
			MemMaxPct:      report.MemMaxPct,
			MemTotalBytes:  report.MemTotalBytes,
			DiskAvgPct:     report.DiskAvgPct,
			DiskMaxPct:     report.DiskMaxPct,
			DiskTotalBytes: report.DiskTotalBytes,
			Load1Avg:       report.Load1Avg,
			NetRxRate:      report.NetRxRate,
			NetTxRate:      report.NetTxRate,
			Detail: &storage.MetricDetail{
				CPUUserPct:      report.CPUUserPct,
				CPUSysPct:       report.CPUSysPct,
				CPUIOWaitPct:    report.CPUIOWaitPct,
				CPUStealPct:     report.CPUStealPct,
				CoreCPUPcts:     report.CoreCPUPcts,
				MemCachedBytes:  report.MemCachedBytes,
				MemBuffersBytes: report.MemBuffersBytes,
				SwapUsedBytes:   report.SwapUsedBytes,
				SwapTotalBytes:  report.SwapTotalBytes,
				DiskReadRate:    report.DiskReadRate,
				DiskWriteRate:   report.DiskWriteRate,
				Load5:           report.Load5,
				Load15:          report.Load15,
				TasksRunning:    report.TasksRunning,
				TasksTotal:      report.TasksTotal,
				UptimeSec:       report.UptimeSec,
				TempC:           report.TempC,
				Containers:      report.Containers,
				DiskSMART:       report.DiskSMART,
			},
			HasRawCounters: true,
			RawRxBytes:     report.RawRxBytes,
			RawTxBytes:     report.RawTxBytes,
		})
		if errors.Is(err, storage.ErrIngestOverloaded) {
			writeError(w, http.StatusServiceUnavailable, "INGEST_OVERLOADED", "ingest queue full, retry later")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to persist metric")
			return
		}
		cmds := s.pendingProbeCommands(r.Context(), node.ID, node.ProbeRevision, report.ProbeRevision, now)
		writeJSON(w, http.StatusOK, protocol.FallbackReportResponse{Accepted: true, Commands: cmds})
	case protocol.MsgProbeResult:
		if err := s.ingestProbeResultPayload(r.Context(), node.ID, env.Payload, now); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, protocol.FallbackReportResponse{Accepted: true})
	default:
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "unsupported envelope type")
	}
}

func (s *server) pendingProbeCommands(ctx context.Context, nodeID string, serverRev, agentRev int64, now time.Time) []protocol.DownlinkCommand {
	if serverRev == agentRev {
		return nil
	}
	rev, targets, err := s.opts.Store.GetNodeProbeTargets(ctx, nodeID)
	if err != nil {
		return nil
	}
	cmd, err := protocol.NewDownlinkCommand(protocol.CmdUpdateProbes, protocol.UpdateProbesPayload{
		Revision: rev,
		Probes:   targets,
	}, now)
	if err != nil {
		return nil
	}
	return []protocol.DownlinkCommand{cmd}
}

func (s *server) ingestProbeResultPayload(ctx context.Context, nodeID string, raw json.RawMessage, now time.Time) error {
	var batch protocol.ProbeResultBatchPayload
	if err := json.Unmarshal(raw, &batch); err != nil {
		return errors.New("invalid probe_result payload")
	}
	if len(batch.Results) == 0 {
		var single protocol.ProbeResultItem
		if err := json.Unmarshal(raw, &single); err == nil && single.ProbeID != "" {
			batch.Results = []protocol.ProbeResultItem{single}
		}
	}
	if len(batch.Results) > protocol.MaxProbesPerNode*2 {
		return errors.New("probe_result batch too large")
	}
	records := make([]storage.ProbeResultRecord, 0, len(batch.Results))
	for _, item := range batch.Results {
		if item.ProbeID == "" {
			continue
		}
		ts := item.TS
		if ts <= 0 {
			ts = now.Unix()
		}
		records = append(records, storage.ProbeResultRecord{
			ProbeID:       item.ProbeID,
			TS:            ts,
			OK:            item.OK,
			LatencyMS:     item.LatencyMS,
			TLSExpireDays: item.TLSExpireDays,
		})
	}
	return s.opts.Store.RecordProbeResults(ctx, nodeID, records)
}

func (s *server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.opts.Store.ListNodesWithLatest(r.Context(), s.now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to list nodes")
		return
	}
	if nodes == nil {
		nodes = []storage.NodeSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	if s.opts.Cipher == nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "encryption cipher not configured")
		return
	}
	var req createNodeRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "name is required")
		return
	}
	if req.BillingResetDay == 0 {
		req.BillingResetDay = 1
	}
	if req.BillingResetDay < 1 || req.BillingResetDay > 28 {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "billing_reset_day must be between 1 and 28")
		return
	}
	if req.ReportIntervalSec <= 0 {
		req.ReportIntervalSec = 30
	}
	if req.BillingMode == "" {
		req.BillingMode = "bidirectional"
	}

	idSuffix, err := randomHex(6)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to generate node id")
		return
	}
	nodeID := "node_" + idSuffix
	agentSecret, err := randomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to generate agent secret")
		return
	}
	sealedSecret, err := s.opts.Cipher.Seal([]byte(agentSecret), []byte("node:"+nodeID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to encrypt agent secret")
		return
	}

	var pubAlias *string
	if trimmed := strings.TrimSpace(req.PublicAlias); trimmed != "" {
		pubAlias = &trimmed
	}

	rec := storage.NodeRecord{
		ID:                nodeID,
		Name:              req.Name,
		AgentSecretEnc:    sealedSecret,
		ReportIntervalSec: req.ReportIntervalSec,
		BillingResetDay:   req.BillingResetDay,
		BillingMode:       req.BillingMode,
		TrafficQuotaBytes: req.TrafficQuotaBytes,
		PublicEnabled:     req.PublicEnabled,
		PublicAlias:       pubAlias,
		PublicRegion:      strings.TrimSpace(req.PublicRegion),
		CreatedTS:         s.now().Unix(),
	}
	if err := s.opts.Store.UpsertNode(r.Context(), rec); err != nil {
		writeError(w, http.StatusConflict, "CONFLICT", "failed to save node (check alias uniqueness)")
		return
	}
	s.invalidatePublicCache()

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":                  nodeID,
		"name":                rec.Name,
		"agent_secret":        agentSecret,
		"report_interval_sec": rec.ReportIntervalSec,
		"billing_reset_day":   rec.BillingResetDay,
		"billing_mode":        rec.BillingMode,
		"traffic_quota_bytes": rec.TrafficQuotaBytes,
		"public_enabled":      rec.PublicEnabled,
	})
}

func (s *server) handlePatchNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	rec, err := s.opts.Store.GetNodeByID(r.Context(), nodeID)
	if errors.Is(err, storage.ErrNodeNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "node not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load node")
		return
	}

	var req patchNodeRequest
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
	if req.ReportIntervalSec != nil {
		if *req.ReportIntervalSec < 5 {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "report_interval_sec must be >= 5")
			return
		}
		rec.ReportIntervalSec = *req.ReportIntervalSec
	}
	if req.BillingResetDay != nil {
		if *req.BillingResetDay < 1 || *req.BillingResetDay > 28 {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "billing_reset_day must be between 1 and 28")
			return
		}
		rec.BillingResetDay = *req.BillingResetDay
	}
	if req.BillingMode != nil {
		rec.BillingMode = *req.BillingMode
	}
	if req.TrafficQuotaBytes != nil {
		rec.TrafficQuotaBytes = *req.TrafficQuotaBytes
	}
	if req.PublicEnabled != nil {
		rec.PublicEnabled = *req.PublicEnabled
	}
	if req.PublicAlias != nil {
		if trimmed := strings.TrimSpace(*req.PublicAlias); trimmed == "" {
			rec.PublicAlias = nil
		} else {
			rec.PublicAlias = &trimmed
		}
	}
	if req.PublicRegion != nil {
		rec.PublicRegion = strings.TrimSpace(*req.PublicRegion)
	}

	if err := s.opts.Store.UpsertNode(r.Context(), rec); err != nil {
		writeError(w, http.StatusConflict, "CONFLICT", "failed to update node")
		return
	}
	s.invalidatePublicCache()

	writeJSON(w, http.StatusOK, map[string]any{"updated": true, "id": rec.ID})
}

func (s *server) handleRotateNodeSecret(w http.ResponseWriter, r *http.Request) {
	if s.opts.Cipher == nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "encryption cipher not configured")
		return
	}
	nodeID := r.PathValue("id")
	rec, err := s.opts.Store.GetNodeByID(r.Context(), nodeID)
	if errors.Is(err, storage.ErrNodeNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "node not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load node")
		return
	}

	newSecret, err := randomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to generate new secret")
		return
	}
	sealed, err := s.opts.Cipher.Seal([]byte(newSecret), []byte("node:"+rec.ID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to encrypt new secret")
		return
	}

	rec.AgentSecretEnc = sealed
	if err := s.opts.Store.UpsertNode(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to save rotated secret")
		return
	}
	s.invalidatePublicCache()

	writeJSON(w, http.StatusOK, map[string]any{
		"id":           rec.ID,
		"agent_secret": newSecret,
	})
}

func (s *server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	err := s.opts.Store.DeleteNode(r.Context(), nodeID)
	if errors.Is(err, storage.ErrNodeNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "node not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to delete node")
		return
	}
	s.invalidatePublicCache()
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleNodeMetrics(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if _, err := s.opts.Store.GetNodeByID(r.Context(), nodeID); errors.Is(err, storage.ErrNodeNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "node not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load node")
		return
	}

	now := s.now().Unix()
	toTS := now
	fromTS := now - 3600
	if rawFrom := r.URL.Query().Get("from"); rawFrom != "" {
		if v, err := strconv.ParseInt(rawFrom, 10, 64); err == nil {
			fromTS = v
		}
	}
	if rawTo := r.URL.Query().Get("to"); rawTo != "" {
		if v, err := strconv.ParseInt(rawTo, 10, 64); err == nil {
			toTS = v
		}
	}

	span := r.URL.Query().Get("span")
	if span == "" {
		span = storage.HistoryAuto
	}
	points, err := s.opts.Store.QueryNodeMetricsSpan(r.Context(), nodeID, fromTS, toTS, now, span)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to query metrics")
		return
	}
	if points == nil {
		points = []storage.MetricPoint{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"node_id": nodeID, "metrics": points})
}

func (s *server) handleGetPublicConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.opts.Store.GetPublicConfig(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load public config")
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *server) handlePatchPublicConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.opts.Store.GetPublicConfig(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load public config")
		return
	}
	var req patchPublicConfigRequest
	if st, code, msg := readLimitedJSON(r, maxAdminPayloadBytes, &req); st != 0 {
		writeError(w, st, code, msg)
		return
	}
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.SiteTitle != nil {
		cfg.SiteTitle = strings.TrimSpace(*req.SiteTitle)
	}
	if req.Announcement != nil {
		cfg.Announcement = strings.TrimSpace(*req.Announcement)
	}
	if req.Theme != nil {
		cfg.Theme = strings.TrimSpace(*req.Theme)
	}

	if err := s.opts.Store.UpdatePublicConfig(r.Context(), cfg); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to update public config")
		return
	}
	s.invalidatePublicCache()
	writeJSON(w, http.StatusOK, cfg)
}

func (s *server) handlePublicStatus(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	if allowed, retryAfter := s.publicLimiter.allow(clientIP(r), now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many public status requests")
		return
	}

	if s.opts.Store == nil {
		if !s.opts.PublicEnabled {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "public status page is disabled")
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=10")
		writeJSON(w, http.StatusOK, s.opts.PublicStatus)
		return
	}

	s.publicCache.mu.RLock()
	if s.publicCache.valid && now.Before(s.publicCache.expires) {
		enabled := s.publicCache.enabled
		cached := s.publicCache.resp
		s.publicCache.mu.RUnlock()
		if !enabled {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "public status page is disabled")
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=5")
		writeJSON(w, http.StatusOK, cached)
		return
	}
	s.publicCache.mu.RUnlock()

	cfg, err := s.opts.Store.GetPublicConfig(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load public status")
		return
	}
	if !cfg.Enabled {
		s.publicCache.mu.Lock()
		s.publicCache.valid = true
		s.publicCache.enabled = false
		s.publicCache.expires = now.Add(publicCacheTTL)
		s.publicCache.mu.Unlock()
		writeError(w, http.StatusNotFound, "NOT_FOUND", "public status page is disabled")
		return
	}

	snaps, err := s.opts.Store.ListPublicNodes(r.Context(), now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to load public nodes")
		return
	}

	views := make([]PublicNodeView, 0, len(snaps))
	for _, sn := range snaps {
		uptime := 0.0
		if sn.Online {
			uptime = 100.0
		}
		var probes []PublicProbeSummary
		if len(sn.Probes) > 0 {
			probes = make([]PublicProbeSummary, 0, len(sn.Probes))
			for _, pr := range sn.Probes {
				probes = append(probes, PublicProbeSummary{
					Name:      pr.Name,
					OK:        pr.OK,
					LatencyMS: pr.LatencyMS,
				})
			}
		}
		views = append(views, PublicNodeView{
			Alias:          sn.Alias,
			Region:         sn.Region,
			Online:         sn.Online,
			Uptime24hPct:   uptime,
			CPUPct:         sn.CPUPct,
			MemPct:         sn.MemPct,
			DiskPct:        sn.DiskPct,
			TrafficUsedPct: sn.TrafficUsedPct,
			Probes:         probes,
		})
	}

	resp := PublicStatusResponse{
		SiteTitle:    cfg.SiteTitle,
		Announcement: cfg.Announcement,
		Theme:        cfg.Theme,
		Nodes:        views,
	}

	s.publicCache.mu.Lock()
	s.publicCache.valid = true
	s.publicCache.enabled = true
	s.publicCache.resp = resp
	s.publicCache.expires = now.Add(publicCacheTTL)
	s.publicCache.mu.Unlock()

	w.Header().Set("Cache-Control", "public, max-age=5")
	writeJSON(w, http.StatusOK, resp)
}
