//go:build lite

// Package transport implements a minimal HTTP/1.1 + zero-reflection JSON client for agent-lite.
package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/agent/aggregator"
	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

// Client sends signed metric summaries using raw HTTP/1.1 without net/http or reflection.
type Client struct {
	scheme     string
	host       string
	serverName string
	addr       string
	basePath   string
	nodeID     string
	secret     []byte
	bodyBuf    bytes.Buffer
	reqBuf     bytes.Buffer
}

// NewClient parses serverURL and constructs a lightweight HTTP/1.1 agent client.
func NewClient(serverURL, nodeID, secret string) *Client {
	scheme, host, serverName, addr, basePath := parseServerURL(serverURL)
	return &Client{
		scheme:     scheme,
		host:       host,
		serverName: serverName,
		addr:       addr,
		basePath:   basePath,
		nodeID:     nodeID,
		secret:     []byte(secret),
	}
}

// PostMetricSummary serializes summary without reflection and POSTs it to /agent/report.
func (c *Client) PostMetricSummary(ctx context.Context, now time.Time, s aggregator.WindowSummary, probeRevision int64) (*protocol.UpdateProbesPayload, error) {
	ts := now.Unix()
	c.encodeMetricEnvelope(ts, s, probeRevision)
	return c.sendBody(ctx, ts)
}

// PostProbeResults serializes probe results without reflection and POSTs them to /agent/report.
func (c *Client) PostProbeResults(ctx context.Context, now time.Time, results []protocol.ProbeResultItem) (*protocol.UpdateProbesPayload, error) {
	if len(results) == 0 {
		return nil, nil
	}
	ts := now.Unix()
	c.encodeProbeEnvelope(ts, results)
	return c.sendBody(ctx, ts)
}

func (c *Client) sendBody(ctx context.Context, ts int64) (*protocol.UpdateProbesPayload, error) {
	if c.addr == "" {
		return nil, errors.New("invalid server URL")
	}

	body := c.bodyBuf.Bytes()
	if len(body) > protocol.MaxAgentPayloadBytes {
		return nil, errors.New("payload exceeds 1 MiB")
	}

	nonce, err := randomHexNonce(16)
	if err != nil {
		return nil, err
	}
	reqPath := c.basePath + protocol.AgentReportPath
	canonical := protocol.CanonicalString("POST", reqPath, c.nodeID, ts, nonce, body)
	sig := protocol.Sign(c.secret, canonical)

	c.buildHTTPRequest(reqPath, ts, nonce, sig, body)

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if c.scheme == "https" {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: c.serverName, MinVersion: tls.VersionTLS12},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", c.addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", c.addr)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(c.reqBuf.Bytes()); err != nil {
		return nil, err
	}

	reader := bufio.NewReaderSize(io.LimitReader(conn, 256<<10), 2048)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !isHTTP200StatusLine(statusLine) {
		return nil, errors.New("server returned non-200 status: " + strings.TrimSpace(statusLine))
	}
	for {
		line, hErr := reader.ReadString('\n')
		if hErr != nil || line == "\r\n" || line == "\n" {
			break
		}
	}
	respBody, _ := io.ReadAll(reader)
	if upd, ok := extractUpdateProbes(respBody); ok {
		return upd, nil
	}
	return nil, nil
}

func isHTTP200StatusLine(line string) bool {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return false
	}
	code, err := strconv.Atoi(fields[1])
	return err == nil && code == 200
}

func (c *Client) encodeProbeEnvelope(ts int64, results []protocol.ProbeResultItem) {
	b := &c.bodyBuf
	b.Reset()
	b.WriteString(`{"v":1,"type":"probe_result","ts":`)
	b.Write(strconv.AppendInt(nil, ts, 10))
	b.WriteString(`,"payload":{"results":[`)
	for i, r := range results {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"probe_id":`)
		appendJSONString(b, r.ProbeID)
		b.WriteString(`,"ts":`)
		b.Write(strconv.AppendInt(nil, r.TS, 10))
		b.WriteString(`,"ok":`)
		if r.OK {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		b.WriteString(`,"latency_ms":`)
		b.Write(strconv.AppendInt(nil, r.LatencyMS, 10))
		if r.TLSExpireDays != nil {
			b.WriteString(`,"tls_expire_days":`)
			b.Write(strconv.AppendInt(nil, int64(*r.TLSExpireDays), 10))
		}
		b.WriteByte('}')
	}
	b.WriteString(`]}}`)
}

func appendJSONString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' || ch == '\\' {
			b.WriteByte('\\')
		}
		if ch >= 0x20 {
			b.WriteByte(ch)
		}
	}
	b.WriteByte('"')
}

func (c *Client) encodeMetricEnvelope(ts int64, s aggregator.WindowSummary, probeRevision int64) {
	b := &c.bodyBuf
	b.Reset()
	b.WriteString(`{"v":1,"type":"metric_report","ts":`)
	b.Write(strconv.AppendInt(nil, ts, 10))
	b.WriteString(`,"payload":{"ts":`)
	b.Write(strconv.AppendInt(nil, ts, 10))
	b.WriteString(`,"sample_count":`)
	b.Write(strconv.AppendInt(nil, int64(s.SampleCount), 10))
	if probeRevision > 0 {
		b.WriteString(`,"probe_revision":`)
		b.Write(strconv.AppendInt(nil, probeRevision, 10))
	}
	if s.OSInfo != "" {
		b.WriteString(`,"os_info":`)
		appendJSONString(b, s.OSInfo)
	}
	b.WriteString(`,"cpu_cores":`)
	b.Write(strconv.AppendInt(nil, int64(s.CPUCores), 10))
	appendFloatField(b, `,"cpu_avg_pct":`, s.CPUAvgPct)
	appendFloatField(b, `,"cpu_max_pct":`, s.CPUMaxPct)
	appendFloatField(b, `,"cpu_user_pct":`, s.CPUUserPct)
	appendFloatField(b, `,"cpu_sys_pct":`, s.CPUSysPct)
	appendFloatField(b, `,"cpu_iowait_pct":`, s.CPUIOWaitPct)
	appendFloatField(b, `,"cpu_steal_pct":`, s.CPUStealPct)
	if len(s.CoreCPUPcts) > 0 {
		b.WriteString(`,"core_cpu_pcts":[`)
		for i, v := range s.CoreCPUPcts {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Write(strconv.AppendFloat(nil, v, 'f', 1, 64))
		}
		b.WriteByte(']')
	}
	appendFloatField(b, `,"mem_avg_pct":`, s.MemAvgPct)
	appendFloatField(b, `,"mem_max_pct":`, s.MemMaxPct)
	appendUintField(b, `,"mem_cached_bytes":`, s.MemCachedBytes)
	appendUintField(b, `,"mem_buffers_bytes":`, s.MemBuffersBytes)
	appendUintField(b, `,"mem_total_bytes":`, s.MemTotalBytes)
	appendUintField(b, `,"swap_used_bytes":`, s.SwapUsedBytes)
	appendUintField(b, `,"swap_total_bytes":`, s.SwapTotalBytes)
	appendFloatField(b, `,"disk_avg_pct":`, s.DiskAvgPct)
	appendFloatField(b, `,"disk_max_pct":`, s.DiskMaxPct)
	appendUintField(b, `,"disk_total_bytes":`, s.DiskTotalBytes)
	appendFloatField(b, `,"disk_read_rate":`, s.DiskReadRate)
	appendFloatField(b, `,"disk_write_rate":`, s.DiskWriteRate)
	appendFloatField(b, `,"load1_avg":`, s.Load1Avg)
	appendFloatField(b, `,"load1_max":`, s.Load1Max)
	appendFloatField(b, `,"load5":`, s.Load5)
	appendFloatField(b, `,"load15":`, s.Load15)
	b.WriteString(`,"tasks_running":`)
	b.Write(strconv.AppendInt(nil, int64(s.TasksRunning), 10))
	b.WriteString(`,"tasks_total":`)
	b.Write(strconv.AppendInt(nil, int64(s.TasksTotal), 10))
	appendUintField(b, `,"uptime_sec":`, s.UptimeSec)
	if s.TempC > 0 {
		appendFloatField(b, `,"temp_c":`, s.TempC)
	}
	appendFloatField(b, `,"net_rx_rate":`, s.NetRxRate)
	appendFloatField(b, `,"net_tx_rate":`, s.NetTxRate)
	appendUintField(b, `,"raw_rx_bytes":`, s.NetRxBytes)
	appendUintField(b, `,"raw_tx_bytes":`, s.NetTxBytes)
	b.WriteString(`}}`)
}

func appendFloatField(b *bytes.Buffer, prefix string, v float64) {
	b.WriteString(prefix)
	b.Write(strconv.AppendFloat(nil, v, 'f', 2, 64))
}

func appendUintField(b *bytes.Buffer, prefix string, v uint64) {
	b.WriteString(prefix)
	b.Write(strconv.AppendUint(nil, v, 10))
}

func (c *Client) buildHTTPRequest(path string, ts int64, nonce, sig string, body []byte) {
	r := &c.reqBuf
	r.Reset()
	r.WriteString("POST ")
	r.WriteString(path)
	r.WriteString(" HTTP/1.1\r\nHost: ")
	r.WriteString(c.host)
	r.WriteString("\r\nUser-Agent: pit-viper-agent-lite\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: ")
	r.Write(strconv.AppendInt(nil, int64(len(body)), 10))
	r.WriteString("\r\n" + protocol.HeaderNodeID + ": ")
	r.WriteString(c.nodeID)
	r.WriteString("\r\n" + protocol.HeaderTimestamp + ": ")
	r.Write(strconv.AppendInt(nil, ts, 10))
	r.WriteString("\r\n" + protocol.HeaderNonce + ": ")
	r.WriteString(nonce)
	r.WriteString("\r\n" + protocol.HeaderSignature + ": ")
	r.WriteString(sig)
	r.WriteString("\r\n\r\n")
	r.Write(body)
}

func parseServerURL(raw string) (scheme, host, serverName, addr, basePath string) {
	s := strings.TrimSpace(raw)
	scheme = "http"
	if strings.HasPrefix(s, "https://") {
		scheme = "https"
		s = strings.TrimPrefix(s, "https://")
	} else if strings.HasPrefix(s, "http://") {
		s = strings.TrimPrefix(s, "http://")
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		host = s[:idx]
		basePath = strings.TrimRight(s[idx:], "/")
	} else {
		host = s
	}
	addr = host
	if h, _, err := net.SplitHostPort(host); err == nil {
		serverName = h
	} else {
		serverName = host
		if host != "" {
			if scheme == "https" {
				addr = host + ":443"
			} else {
				addr = host + ":80"
			}
		}
	}
	return scheme, host, serverName, addr, basePath
}

func randomHexNonce(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
