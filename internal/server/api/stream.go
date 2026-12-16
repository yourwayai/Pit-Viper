package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/yourwayai/Pit-Viper/internal/protocol"
	"github.com/yourwayai/Pit-Viper/internal/server/storage"
)

type liveStreamHub struct {
	mu      sync.Mutex
	clients map[string]chan protocol.DownlinkCommand
	subs    map[string]map[chan []byte]struct{}
}

func newLiveStreamHub() *liveStreamHub {
	return &liveStreamHub{clients: map[string]chan protocol.DownlinkCommand{}, subs: map[string]map[chan []byte]struct{}{}}
}
func (h *liveStreamHub) attach(id string) chan protocol.DownlinkCommand {
	h.mu.Lock()
	ch := make(chan protocol.DownlinkCommand, 4)
	h.clients[id] = ch
	active := len(h.subs[id]) > 0
	h.mu.Unlock()
	if active {
		h.command(id, true)
	}
	return ch
}
func (h *liveStreamHub) detach(id string, ch chan protocol.DownlinkCommand) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients[id] == ch {
		delete(h.clients, id)
	}
}
func (h *liveStreamHub) command(id string, enabled bool) {
	h.mu.Lock()
	ch := h.clients[id]
	h.mu.Unlock()
	if ch == nil {
		return
	}
	cmd, err := protocol.NewDownlinkCommand(protocol.CmdSetStream, protocol.SetStreamPayload{Enabled: enabled, IntervalMS: 1000, TTLSec: protocol.MaxStreamTTLSec}, time.Now())
	if err == nil {
		select {
		case ch <- cmd:
		default:
		}
	}
}
func (h *liveStreamHub) subscribe(id string) chan []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := make(chan []byte, 4)
	if h.subs[id] == nil {
		h.subs[id] = map[chan []byte]struct{}{}
	}
	first := len(h.subs[id]) == 0
	h.subs[id][ch] = struct{}{}
	if first {
		go h.command(id, true)
	}
	return ch
}
func (h *liveStreamHub) unsubscribe(id string, ch chan []byte) {
	h.mu.Lock()
	delete(h.subs[id], ch)
	last := len(h.subs[id]) == 0
	if last {
		delete(h.subs, id)
	}
	h.mu.Unlock()
	if last {
		h.command(id, false)
	}
}
func (h *liveStreamHub) publish(id string, b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[id] {
		select {
		case ch <- append([]byte(nil), b...):
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- append([]byte(nil), b...):
			default:
			}
		}
	}
}

func (s *server) handleNodeStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.opts.Store.GetNodeByID(r.Context(), id); errors.Is(err, storage.ErrNodeNotFound) {
		writeError(w, 404, "NOT_FOUND", "node not found")
		return
	} else if err != nil {
		writeError(w, 500, "INTERNAL", "failed to load node")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, 500, "INTERNAL", "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	ch := s.streams.subscribe(id)
	defer s.streams.unsubscribe(id, ch)
	_, _ = w.Write([]byte(": connected\n\n"))
	flusher.Flush()
	keep := time.NewTicker(20 * time.Second)
	defer keep.Stop()
	refresh := time.NewTicker(60 * time.Second)
	defer refresh.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-ch:
			_, _ = w.Write(append(append([]byte("data: "), b...), '\n', '\n'))
			flusher.Flush()
		case <-keep.C:
			_, _ = w.Write([]byte(": keepalive\n\n"))
			flusher.Flush()
		case <-refresh.C:
			s.streams.command(id, true)
		}
	}
}

func (s *server) handleAgentWebSocket(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.Header.Get(protocol.HeaderNodeID))
	ts, e1 := strconv.ParseInt(r.Header.Get(protocol.HeaderTimestamp), 10, 64)
	nonce := r.Header.Get(protocol.HeaderNonce)
	sig := r.Header.Get(protocol.HeaderSignature)
	if s.opts.Store == nil || s.opts.Cipher == nil || nodeID == "" || e1 != nil || protocol.ValidateTimestamp(ts, s.now()) != nil || nonce == "" || sig == "" {
		writeError(w, 401, "UNAUTHORIZED", "invalid agent websocket credentials")
		return
	}
	node, err := s.opts.Store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		writeError(w, 401, "UNAUTHORIZED", "unknown node")
		return
	}
	secret, err := s.opts.Cipher.Open(node.AgentSecretEnc, []byte("node:"+node.ID))
	if err != nil {
		writeError(w, 401, "UNAUTHORIZED", "invalid agent secret")
		return
	}
	if err = protocol.VerifySignature(secret, protocol.CanonicalString(http.MethodGet, r.URL.Path, nodeID, ts, nonce, nil), sig); err != nil {
		writeError(w, 401, "UNAUTHORIZED", "invalid signature")
		return
	}
	if err = s.nonceStore.CheckAndRecord(nodeID, nonce, s.now()); err != nil {
		writeError(w, 409, "REPLAY_DETECTED", "websocket nonce replay")
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = c.Close(websocket.StatusNormalClosure, "") }()
	commands := s.streams.attach(nodeID)
	defer s.streams.detach(nodeID, commands)
	type frame struct {
		env protocol.Envelope
		err error
	}
	incoming := make(chan frame, 1)
	go func() {
		for {
			_, b, e := c.Read(r.Context())
			select {
			case incoming <- frame{err: e, env: decodeEnvelope(b)}:
			case <-r.Context().Done():
				return
			}
			if e != nil {
				return
			}
		}
	}()
	for {
		select {
		case <-r.Context().Done():
			return
		case cmd := <-commands:
			b, e := json.Marshal(cmd)
			if e != nil {
				return
			}
			if e = c.Write(r.Context(), websocket.MessageText, b); e != nil {
				return
			}
		case f := <-incoming:
			if f.err != nil {
				return
			}
			if f.env.Type != protocol.MsgMetricReport {
				continue
			}
			var m protocol.MetricReportPayload
			if json.Unmarshal(f.env.Payload, &m) == nil {
				b, e := json.Marshal(m)
				if e == nil {
					s.streams.publish(nodeID, b)
				}
				for _, cmd := range s.pendingProbeCommands(r.Context(), nodeID, node.ProbeRevision, m.ProbeRevision, s.now()) {
					select {
					case commands <- cmd:
					default:
					}
				}
			}
		}
	}
}

func decodeEnvelope(b []byte) protocol.Envelope {
	var e protocol.Envelope
	_ = json.Unmarshal(b, &e)
	return e
}
