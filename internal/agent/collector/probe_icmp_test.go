//go:build linux || darwin

package collector

import (
	"encoding/binary"
	"testing"
)

func TestICMPChecksumAndEchoPacket(t *testing.T) {
	pkt := buildICMPEchoPacket(8, 0x1234, 7)
	if len(pkt) != 16 {
		t.Fatalf("expected 16-byte packet, got %d", len(pkt))
	}
	if pkt[0] != 8 || pkt[1] != 0 {
		t.Fatalf("unexpected type/code: %d/%d", pkt[0], pkt[1])
	}
	if got := binary.BigEndian.Uint16(pkt[4:6]); got != 0x1234 {
		t.Fatalf("unexpected id: %x", got)
	}
	if got := binary.BigEndian.Uint16(pkt[6:8]); got != 7 {
		t.Fatalf("unexpected seq: %d", got)
	}
	if string(pkt[8:]) != "pitviper" {
		t.Fatalf("unexpected payload %q", string(pkt[8:]))
	}
	// A checksum computed over the packet including its checksum field must be zero.
	if sum := icmpChecksum(pkt); sum != 0 {
		t.Fatalf("packet checksum does not verify: %#x", sum)
	}
	// Odd-length data path.
	if got := icmpChecksum([]byte{0x01, 0x02, 0x03}); got == 0 {
		t.Fatal("expected non-zero checksum for odd-length data")
	}
}

func TestMatchICMPEchoReply(t *testing.T) {
	reply := buildICMPEchoPacket(0, 0x1234, 7)

	if !matchICMPEchoReply(reply, 0, 7, false, 0) {
		t.Fatal("expected valid reply to match")
	}
	if !matchICMPEchoReply(reply, 0, 7, true, 0x1234) {
		t.Fatal("expected valid reply with matching id to match")
	}
	if matchICMPEchoReply(reply, 0, 7, true, 0x9999) {
		t.Fatal("expected mismatched id to be rejected")
	}
	if matchICMPEchoReply(reply, 8, 7, false, 0) {
		t.Fatal("expected wrong type to be rejected")
	}
	if matchICMPEchoReply(reply, 0, 8, false, 0) {
		t.Fatal("expected wrong sequence to be rejected")
	}
	badCode := append([]byte(nil), reply...)
	badCode[1] = 1
	if matchICMPEchoReply(badCode, 0, 7, false, 0) {
		t.Fatal("expected non-zero code to be rejected")
	}
	if matchICMPEchoReply(reply[:7], 0, 7, false, 0) {
		t.Fatal("expected short packet to be rejected")
	}

	// macOS SOCK_DGRAM replies may include a 20-byte IPv4 header.
	ipv4 := make([]byte, 20+len(reply))
	ipv4[0] = 0x45
	copy(ipv4[20:], reply)
	if !matchICMPEchoReply(ipv4, 0, 7, false, 0) {
		t.Fatal("expected IPv4-header-prefixed reply to match")
	}
	// Header with options (IHL=6 => 24 bytes).
	withOptions := make([]byte, 24+len(reply))
	withOptions[0] = 0x46
	copy(withOptions[24:], reply)
	if !matchICMPEchoReply(withOptions, 0, 7, false, 0) {
		t.Fatal("expected IPv4 options-header-prefixed reply to match")
	}
}

func TestResolveProbeIP(t *testing.T) {
	cases := []struct {
		target string
		want   string
	}{
		{"127.0.0.1", "127.0.0.1"},
		{"127.0.0.1:8080", "127.0.0.1"},
		{"[::1]:443", "::1"},
		{"2001:db8::1", "2001:db8::1"},
	}
	for _, tc := range cases {
		ip, err := resolveProbeIP(t.Context(), tc.target)
		if err != nil {
			t.Fatalf("resolveProbeIP(%q): %v", tc.target, err)
		}
		if ip.String() != tc.want {
			t.Fatalf("resolveProbeIP(%q) = %s, want %s", tc.target, ip, tc.want)
		}
	}
}
