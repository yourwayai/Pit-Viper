package collector

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
)

func TestProbeRunnerTCPAndHTTPAndTLS(t *testing.T) {
	ctx := context.Background()
	runner := NewProbeRunner()

	// 1. TCP listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tcpRes, err := runner.Run(ctx, protocol.ProbeTarget{
		ID:        "p_tcp",
		Kind:      "tcp",
		Target:    ln.Addr().String(),
		TimeoutMS: 2000,
	})
	if err != nil || !tcpRes.OK {
		t.Fatalf("expected tcp probe OK, got %+v (err=%v)", tcpRes, err)
	}

	// 2. HTTP server (200 OK vs 503 failure)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	httpOK, err := runner.Run(ctx, protocol.ProbeTarget{
		ID:        "p_http_ok",
		Kind:      "http",
		Target:    httpSrv.URL + "/ok",
		TimeoutMS: 2000,
	})
	if err != nil || !httpOK.OK {
		t.Fatalf("expected HTTP 200 OK, got %+v (err=%v)", httpOK, err)
	}

	httpFail, err := runner.Run(ctx, protocol.ProbeTarget{
		ID:        "p_http_fail",
		Kind:      "http",
		Target:    httpSrv.URL + "/fail",
		TimeoutMS: 2000,
	})
	if err != nil || httpFail.OK {
		t.Fatalf("expected HTTP 503 to report OK=false, got %+v (err=%v)", httpFail, err)
	}

	// 3. HTTPS server with valid test root CA -> verifies TLSExpireDays
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tlsSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	tlsRunner := &DefaultProbeRunner{rootCAs: pool}

	tlsRes, err := tlsRunner.Run(ctx, protocol.ProbeTarget{
		ID:        "p_https",
		Kind:      "https",
		Target:    tlsSrv.URL,
		TimeoutMS: 2000,
	})
	if err != nil || !tlsRes.OK || tlsRes.TLSExpireDays == nil {
		t.Fatalf("expected HTTPS probe OK with TLSExpireDays, got %+v (err=%v)", tlsRes, err)
	}

	// Untrusted CA must fail verification while still reporting TLSExpireDays
	untrustedRes, err := runner.Run(ctx, protocol.ProbeTarget{
		ID:        "p_https_untrusted",
		Kind:      "https",
		Target:    tlsSrv.URL,
		TimeoutMS: 2000,
	})
	if err != nil || untrustedRes.OK || untrustedRes.TLSExpireDays == nil {
		t.Fatalf("expected untrusted HTTPS OK=false with TLSExpireDays, got %+v (err=%v)", untrustedRes, err)
	}
}

func TestProbeSchedulerClampsAndIntervals(t *testing.T) {
	sched := NewProbeScheduler(nil)
	err := sched.ApplyUpdate(protocol.UpdateProbesPayload{
		Revision: 7,
		Probes: []protocol.ProbeTarget{
			{ID: "p1", Kind: "tcp", Target: "127.0.0.1:1", IntervalSec: 3, TimeoutMS: 200},
		},
	})
	if err != nil {
		t.Fatalf("ApplyUpdate: %v", err)
	}
	if sched.Revision() != 7 {
		t.Fatalf("expected revision 7, got %d", sched.Revision())
	}

	now := time.Now()
	first := sched.RunDue(context.Background(), now)
	if len(first) != 1 {
		t.Fatalf("expected 1 probe run on initial tick, got %d", len(first))
	}

	// 5 seconds later (< MinProbeIntervalSec=15): must NOT run again
	second := sched.RunDue(context.Background(), now.Add(5*time.Second))
	if len(second) != 0 {
		t.Fatalf("expected 0 probes within clamped 15s interval, got %d", len(second))
	}

	// 16 seconds later: must run again
	third := sched.RunDue(context.Background(), now.Add(16*time.Second))
	if len(third) != 1 {
		t.Fatalf("expected 1 probe run after 16s, got %d", len(third))
	}
}
