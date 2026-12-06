//go:build linux || darwin

package collector

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"
)

var icmpSeq atomic.Uint32

func runICMPProbe(ctx context.Context, target string, timeout time.Duration) (bool, int64) {
	ip, err := resolveProbeIP(ctx, target)
	if err != nil {
		return false, 0
	}

	seq := uint16(icmpSeq.Add(1))
	id := uint16(os.Getpid() & 0xffff)
	start := time.Now()

	if ip4 := ip.To4(); ip4 != nil {
		if ok, done := icmpEchoDatagramV4(ip4, id, seq, timeout); done {
			return ok, time.Since(start).Milliseconds()
		}
		ok := icmpEchoRaw(ctx, "ip4:icmp", &net.IPAddr{IP: ip4}, 8, 0, id, seq, timeout)
		return ok, time.Since(start).Milliseconds()
	}

	ip6 := ip.To16()
	if ip6 == nil {
		return false, 0
	}
	if ok, done := icmpEchoDatagramV6(ip6, id, seq, timeout); done {
		return ok, time.Since(start).Milliseconds()
	}
	ok := icmpEchoRaw(ctx, "ip6:ipv6-icmp", &net.IPAddr{IP: ip6}, 128, 129, id, seq, timeout)
	return ok, time.Since(start).Milliseconds()
}

func resolveProbeIP(ctx context.Context, target string) (net.IP, error) {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, err
	}
	for _, candidate := range ips {
		if candidate.IP.To4() != nil {
			return candidate.IP, nil
		}
	}
	return ips[0].IP, nil
}

func buildICMPEchoPacket(icmpType byte, id, seq uint16) []byte {
	pkt := make([]byte, 16)
	pkt[0] = icmpType
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], "pitviper")
	cs := icmpChecksum(pkt)
	binary.BigEndian.PutUint16(pkt[2:4], cs)
	return pkt
}

func icmpChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func matchICMPEchoReply(buf []byte, expectedType byte, expectedSeq uint16, checkID bool, expectedID uint16) bool {
	payload := buf
	// macOS SOCK_DGRAM ICMP responses include the 20-byte IPv4 header.
	if expectedType == 0 && len(payload) >= 28 && (payload[0]>>4) == 4 {
		ihl := int(payload[0]&0x0f) * 4
		if ihl >= 20 && len(payload) >= ihl+8 {
			payload = payload[ihl:]
		}
	}
	if len(payload) < 8 {
		return false
	}
	if payload[0] != expectedType || payload[1] != 0 {
		return false
	}
	if checkID && binary.BigEndian.Uint16(payload[4:6]) != expectedID {
		return false
	}
	return binary.BigEndian.Uint16(payload[6:8]) == expectedSeq
}

func icmpEchoDatagramV4(ip4 net.IP, id, seq uint16, timeout time.Duration) (ok bool, supported bool) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err != nil {
		return false, false
	}
	defer func() { _ = syscall.Close(fd) }()

	tv := syscall.NsecToTimeval(timeout.Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv)

	var addr [4]byte
	copy(addr[:], ip4.To4())
	sa := &syscall.SockaddrInet4{Addr: addr}
	pkt := buildICMPEchoPacket(8, id, seq)
	if err := syscall.Sendto(fd, pkt, 0, sa); err != nil {
		return false, true
	}

	buf := make([]byte, 1500)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return false, true
		}
		if matchICMPEchoReply(buf[:n], 0, seq, false, 0) {
			return true, true
		}
	}
	return false, true
}

func icmpEchoDatagramV6(ip6 net.IP, id, seq uint16, timeout time.Duration) (ok bool, supported bool) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMPV6)
	if err != nil {
		return false, false
	}
	defer func() { _ = syscall.Close(fd) }()

	tv := syscall.NsecToTimeval(timeout.Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv)

	var addr [16]byte
	copy(addr[:], ip6.To16())
	sa := &syscall.SockaddrInet6{Addr: addr}
	pkt := buildICMPEchoPacket(128, id, seq)
	if err := syscall.Sendto(fd, pkt, 0, sa); err != nil {
		return false, true
	}

	buf := make([]byte, 1500)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return false, true
		}
		if matchICMPEchoReply(buf[:n], 129, seq, false, 0) {
			return true, true
		}
	}
	return false, true
}

func icmpEchoRaw(ctx context.Context, network string, dst *net.IPAddr, reqType, replyType byte, id, seq uint16, timeout time.Duration) bool {
	listenAddr := "0.0.0.0"
	if network == "ip6:ipv6-icmp" {
		listenAddr = "::"
	}
	conn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	pkt := buildICMPEchoPacket(reqType, id, seq)
	if _, err := conn.WriteTo(pkt, dst); err != nil {
		return false
	}

	buf := make([]byte, 1500)
	for time.Now().Before(deadline) {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return false
		}
		if matchICMPEchoReply(buf[:n], replyType, seq, true, id) {
			return true
		}
	}
	return false
}
