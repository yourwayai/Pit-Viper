//go:build !linux && !darwin

package collector

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"sync/atomic"
	"time"
)

var icmpSeq atomic.Uint32

func runICMPProbe(ctx context.Context, target string, timeout time.Duration) (bool, int64) {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return false, 0
	}
	ip := ips[0].IP
	network := "ip4:icmp"
	listenAddr := "0.0.0.0"
	var reqType, replyType byte = 8, 0
	if ip.To4() == nil {
		network = "ip6:ipv6-icmp"
		listenAddr = "::"
		reqType, replyType = 128, 129
	}

	conn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		return false, 0
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)

	id := uint16(os.Getpid() & 0xffff)
	seq := uint16(icmpSeq.Add(1))
	pkt := make([]byte, 16)
	pkt[0] = reqType
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], "pitviper")
	var sum uint32
	for i := 0; i < len(pkt); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[2:4], ^uint16(sum))

	start := time.Now()
	if _, err := conn.WriteTo(pkt, &net.IPAddr{IP: ip}); err != nil {
		return false, time.Since(start).Milliseconds()
	}

	buf := make([]byte, 1500)
	for time.Now().Before(deadline) {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return false, time.Since(start).Milliseconds()
		}
		if n >= 8 && buf[0] == replyType && buf[1] == 0 &&
			binary.BigEndian.Uint16(buf[4:6]) == id &&
			binary.BigEndian.Uint16(buf[6:8]) == seq {
			return true, time.Since(start).Milliseconds()
		}
	}
	return false, time.Since(start).Milliseconds()
}
