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
func (c *Client) PostMetricSummary(ctx context.Context, now time.Time, s aggregator.WindowSummary) error {
	if c.addr == "" {
		return errors.New("invalid server URL")
	}

	ts := now.Unix()
	c.encodeMetricEnvelope(ts, s)
	body := c.bodyBuf.Bytes()
	if len(body) > protocol.MaxAgentPayloadBytes {
		return errors.New("payload exceeds 1 MiB")
	}

	nonce, err := randomHexNonce(16)
	if err != nil {
		return err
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
		return err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(c.reqBuf.Bytes()); err != nil {
		return err
	}

	reader := bufio.NewReaderSize(io.LimitReader(conn, 8192), 1024)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(statusLine, " 200 ") {
		return errors.New("server returned non-200 status: " + strings.TrimSpace(statusLine))
	}
	return nil
}

func (c *Client) encodeMetricEnvelope(ts int64, s aggregator.WindowSummary) {
	b := &c.bodyBuf
	b.Reset()
	b.WriteString(`{"v":1,"type":"metric_report","ts":`)
	b.Write(strconv.AppendInt(nil, ts, 10))
	b.WriteString(`,"payload":{"ts":`)
	b.Write(strconv.AppendInt(nil, ts, 10))
	b.WriteString(`,"sample_count":`)
	b.Write(strconv.AppendInt(nil, int64(s.SampleCount), 10))
	b.WriteString(`,"cpu_cores":`)
	b.Write(strconv.AppendInt(nil, int64(s.CPUCores), 10))
	appendFloatField(b, `,"cpu_avg_pct":`, s.CPUAvgPct)
	appendFloatField(b, `,"cpu_max_pct":`, s.CPUMaxPct)
	appendFloatField(b, `,"mem_avg_pct":`, s.MemAvgPct)
	appendFloatField(b, `,"mem_max_pct":`, s.MemMaxPct)
	b.WriteString(`,"mem_total_bytes":`)
	b.Write(strconv.AppendUint(nil, s.MemTotalBytes, 10))
	appendFloatField(b, `,"disk_avg_pct":`, s.DiskAvgPct)
	appendFloatField(b, `,"disk_max_pct":`, s.DiskMaxPct)
	b.WriteString(`,"disk_total_bytes":`)
	b.Write(strconv.AppendUint(nil, s.DiskTotalBytes, 10))
	appendFloatField(b, `,"load1_avg":`, s.Load1Avg)
	appendFloatField(b, `,"load1_max":`, s.Load1Max)
	appendFloatField(b, `,"net_rx_rate":`, s.NetRxRate)
	appendFloatField(b, `,"net_tx_rate":`, s.NetTxRate)
	b.WriteString(`,"raw_rx_bytes":`)
	b.Write(strconv.AppendUint(nil, s.NetRxBytes, 10))
	b.WriteString(`,"raw_tx_bytes":`)
	b.Write(strconv.AppendUint(nil, s.NetTxBytes, 10))
	b.WriteString(`}}`)
}

func appendFloatField(b *bytes.Buffer, prefix string, v float64) {
	b.WriteString(prefix)
	b.Write(strconv.AppendFloat(nil, v, 'f', 2, 64))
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
