package collector

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

// ProbeResult captures the outcome of a single read-only ICMP/TCP/HTTP/TLS check.
type ProbeResult = protocol.ProbeResultItem

// ProbeRunner executes read-only probes constrained to protocol.MaxProbesPerNode.
type ProbeRunner interface {
	Run(ctx context.Context, target protocol.ProbeTarget) (ProbeResult, error)
}

// DefaultProbeRunner executes read-only ICMP, TCP, HTTP, and HTTPS/TLS probes without net/http or os/exec.
type DefaultProbeRunner struct {
	rootCAs *x509.CertPool // nil uses system roots (non-nil in unit tests)
}

// NewProbeRunner creates a read-only ProbeRunner safe for both standard and lite agents.
func NewProbeRunner() *DefaultProbeRunner {
	return &DefaultProbeRunner{}
}

// Run executes a single probe target and records availability, latency, and optional TLS expiry days.
func (r *DefaultProbeRunner) Run(ctx context.Context, target protocol.ProbeTarget) (ProbeResult, error) {
	timeout := time.Duration(target.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	now := time.Now()
	res := ProbeResult{
		ProbeID: target.ID,
		TS:      now.Unix(),
	}

	switch target.Kind {
	case "tcp":
		ok, latency := runTCPProbe(probeCtx, target.Target, timeout)
		res.OK = ok
		res.LatencyMS = latency
		return res, nil
	case "http", "https":
		ok, latency, expireDays := r.runHTTPProbe(probeCtx, target.Kind, target.Target, timeout)
		res.OK = ok
		res.LatencyMS = latency
		res.TLSExpireDays = expireDays
		return res, nil
	case "icmp":
		ok, latency := runICMPProbe(probeCtx, target.Target, timeout)
		res.OK = ok
		res.LatencyMS = latency
		return res, nil
	default:
		return res, errors.New("unsupported probe kind")
	}
}

func runTCPProbe(ctx context.Context, target string, timeout time.Duration) (bool, int64) {
	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", strings.TrimSpace(target))
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return false, latency
	}
	_ = conn.Close()
	return true, latency
}

func (r *DefaultProbeRunner) runHTTPProbe(ctx context.Context, kind, rawTarget string, timeout time.Duration) (bool, int64, *int) {
	scheme, hostHeader, serverName, dialAddr, reqPath := parseProbeURL(kind, rawTarget)
	if dialAddr == "" {
		return false, 0, nil
	}

	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return false, time.Since(start).Milliseconds(), nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	var expireDays *int
	var rwConn net.Conn = conn

	if scheme == "https" {
		var leafNotAfter time.Time
		var hasLeaf bool
		tlsCfg := &tls.Config{
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // Verified via VerifyConnection below so leafNotAfter is still captured on invalid/expired certs.
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) > 0 {
					leafNotAfter = cs.PeerCertificates[0].NotAfter
					hasLeaf = true
				}
				if len(cs.PeerCertificates) == 0 {
					return errors.New("no peer certificates")
				}
				intermediates := x509.NewCertPool()
				for _, cert := range cs.PeerCertificates[1:] {
					intermediates.AddCert(cert)
				}
				opts := x509.VerifyOptions{
					DNSName:       serverName,
					Roots:         r.rootCAs,
					Intermediates: intermediates,
					CurrentTime:   time.Now(),
				}
				_, vErr := cs.PeerCertificates[0].Verify(opts)
				return vErr
			},
		}
		tlsConn := tls.Client(conn, tlsCfg)
		hsErr := tlsConn.HandshakeContext(ctx)
		if hasLeaf {
			days := int(time.Until(leafNotAfter).Hours() / 24)
			expireDays = &days
		}
		if hsErr != nil {
			return false, time.Since(start).Milliseconds(), expireDays
		}
		rwConn = tlsConn
	}

	req := "GET " + reqPath + " HTTP/1.1\r\nHost: " + hostHeader +
		"\r\nUser-Agent: Pit-Viper-Probe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := rwConn.Write([]byte(req)); err != nil {
		return false, time.Since(start).Milliseconds(), expireDays
	}

	reader := bufio.NewReaderSize(rwConn, 1024)
	statusLine, err := reader.ReadString('\n')
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return false, latency, expireDays
	}
	code := parseHTTPStatusCode(statusLine)
	return code >= 200 && code < 400, latency, expireDays
}

func parseHTTPStatusCode(statusLine string) int {
	parts := strings.Fields(strings.TrimSpace(statusLine))
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return 0
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0
	}
	return code
}

func parseProbeURL(defaultScheme, raw string) (scheme, hostHeader, serverName, dialAddr, reqPath string) {
	s := strings.TrimSpace(raw)
	scheme = defaultScheme
	if strings.HasPrefix(s, "https://") {
		scheme = "https"
		s = strings.TrimPrefix(s, "https://")
	} else if strings.HasPrefix(s, "http://") {
		scheme = "http"
		s = strings.TrimPrefix(s, "http://")
	}
	if scheme != "http" && scheme != "https" {
		scheme = "http"
	}

	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		hostHeader = s[:idx]
		reqPath = s[idx:]
	} else {
		hostHeader = s
		reqPath = "/"
	}
	if reqPath == "" {
		reqPath = "/"
	}

	dialAddr = hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		serverName = h
	} else {
		serverName = strings.Trim(hostHeader, "[]")
		if hostHeader != "" {
			if scheme == "https" {
				dialAddr = net.JoinHostPort(serverName, "443")
			} else {
				dialAddr = net.JoinHostPort(serverName, "80")
			}
		}
	}
	return scheme, hostHeader, serverName, dialAddr, reqPath
}
