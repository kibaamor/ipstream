package ipstream_test

import (
	"bytes"
	"math/rand"
	"net/netip"
	"testing"

	"github.com/kibaamor/ipstream"
)

// e2eIPForms mix valid and invalid IP spellings, zones, and port suffixes.
var e2eIPForms = []string{
	"192.168.1.1", "10.0.0.2", "255.255.255.255", "0.0.0.0", "8.8.8.8",
	"::1", "::", "2001:db8::1", "fe80::1", "fe80::1%eth0", "fe80::1%1",
	"FE80::ABCD%ABC.DEF", "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
	"::ffff:192.168.1.1", "64:ff9b::192.0.2.33", "192.168.1.100:54321",
	"1.2.3.4:80", "1.2.3.4::1", "::1:2:3:4:5:6:7", "1:2:3:4:5:6:7::",
	"1:2:3:4:5:6:7:8:9", "2001:db8:::1", "12345::", "00:00:00", "12:34:56",
	"dead.beef.cafe.1", "fe80::1%abcdefabcdefabcd", "999.1.1.1", "1.2.3",
	"::ffff:999.1.1.1", "fe80::1%", "1:2:3:4:5:6:1.2.3.4",
}

// e2eProse fragments provide delimiter runs and stray hex letters, the
// false-positive classes real log streams contain.
var e2eProse = []string{
	"src=", " dst=", "status=200", "msg=ok", "\n", "GET /path HTTP/1.1",
	"2024-01-01T00:00:00Z", "web1 app[123]:", "connection from", "accepted",
	"the quick brown fox", "cafe face dead beef", "a", "e", "ee", "f", "=",
	" ", "  ", "-", "user-agent=Mozilla/5.0", "x", "z", "~", "_", "%",
}

const e2eSprinkleAlphabet = "0123456789abcdefABCDEF:.%_-~ xyz="

// genE2EInput builds a mixed input from IP forms, prose fragments, and
// random sprinkles of a mixed alphabet. IP forms are always preceded by a
// delimiter so no token run reaches maxTokenLen. The overflow path's segment
// splitting is chunk-dependent in oversized-run corners (a known property,
// covered by the dedicated overflow and chunk-invariance suites, which pin
// the addr-sequence invariant in that regime), so per-segment property
// checks would be unstable there. This test stays inside the chunk-stable
// segment regime.
func genE2EInput(rnd *rand.Rand) []byte {
	var buf []byte
	pieces := 5 + rnd.Intn(25)
	for j := 0; j < pieces; j++ {
		if rnd.Intn(2) == 0 {
			buf = append(buf, ' ')
			buf = append(buf, e2eIPForms[rnd.Intn(len(e2eIPForms))]...)
		} else {
			buf = append(buf, e2eProse[rnd.Intn(len(e2eProse))]...)
		}
		if rnd.Intn(8) == 0 {
			for k := 0; k < 1+rnd.Intn(6); k++ {
				buf = append(buf, e2eSprinkleAlphabet[rnd.Intn(len(e2eSprinkleAlphabet))])
			}
		}
	}
	return buf
}

type e2eSegment struct {
	raw  []byte
	addr netip.Addr
}

// runE2E streams input through a fresh Streamer with random Write chunking
// (1..64 bytes per call) and returns the collected segments.
func runE2E(t *testing.T, input []byte, rnd *rand.Rand) []e2eSegment {
	t.Helper()
	var segments []e2eSegment
	s := ipstream.NewStreamer(ipstream.HandleFunc(func(raw []byte, addr netip.Addr) {
		segments = append(segments, e2eSegment{raw: append([]byte(nil), raw...), addr: addr})
	}))
	p := input
	for len(p) > 0 {
		cs := 1 + rnd.Intn(64)
		if cs > len(p) {
			cs = len(p)
		}
		s.Write(p[:cs])
		p = p[cs:]
	}
	s.Flush()
	return segments
}

// TestIPv6E2EDifferentialProperty runs generated mixed inputs through the
// streamer with random chunking and checks, for every emitted segment
// containing a colon:
//
//   - an emitted valid address equals netip.ParseAddr of the segment bytes
//     (no false positives);
//   - a zone-free segment netip.ParseAddr accepts as an address is emitted
//     valid (no valid IPv6 is dropped). Zone-bearing segments are exempt
//     from the drop check: the scanner's structural domain rules (the
//     15-byte zone cap from Linux IFNAMSIZ, and zone position) intentionally
//     exclude some netip-acceptable forms;
//   - concatenating all raw segments reproduces the input exactly.
func TestIPv6E2EDifferentialProperty(t *testing.T) {
	rnd := rand.New(rand.NewSource(31337)) //nolint:gosec // deterministic test seed
	const inputs = 10000
	for i := 0; i < inputs; i++ {
		input := genE2EInput(rnd)
		segments := runE2E(t, input, rnd)

		for _, seg := range segments {
			if !bytes.Contains(seg.raw, []byte{':'}) {
				continue // IPv4-only and non-IP segments are out of this contract
			}
			want, wantErr := netip.ParseAddr(string(seg.raw))
			if seg.addr.IsValid() {
				if wantErr != nil {
					t.Fatalf("input %d: segment %q emitted valid but netip rejects: %v", i, seg.raw, wantErr)
				}
				if want != seg.addr {
					t.Fatalf("input %d: segment %q emitted %v, netip says %v", i, seg.raw, seg.addr, want)
				}
			} else if wantErr == nil && !bytes.Contains(seg.raw, []byte{'%'}) {
				t.Fatalf("input %d: segment %q is a valid address per netip (%v) but was emitted invalid", i, seg.raw, want)
			}
		}

		var reconstructed []byte
		for _, seg := range segments {
			reconstructed = append(reconstructed, seg.raw...)
		}
		if !bytes.Equal(reconstructed, input) {
			t.Fatalf("input %d: reconstruction mismatch", i)
		}
	}
}

// TestIPv6E2EOversizedZoneRejected pins the scanner's intentional domain
// rule: a zone longer than 15 bytes (Linux IFNAMSIZ) is emitted as a
// non-IP segment even though netip.ParseAddr would accept it.
func TestIPv6E2EOversizedZoneRejected(t *testing.T) {
	input := []byte("x fe80::1%1234567890abcdef y")
	segments := runE2E(t, input, rand.New(rand.NewSource(7))) //nolint:gosec // deterministic test seed
	for _, seg := range segments {
		if bytes.Equal(seg.raw, []byte("fe80::1%1234567890abcdef")) && seg.addr.IsValid() {
			t.Fatalf("oversized-zone token emitted valid: %v", seg.addr)
		}
	}
}

// TestIPv6E2EKnownFormsEmitted checks that known-valid forms, including the
// 8-colon compressed forms, are reported as valid addresses end to end.
func TestIPv6E2EKnownFormsEmitted(t *testing.T) {
	forms := []string{
		"::", "::1", "1:2:3:4:5:6:7:8",
		"::1:2:3:4:5:6:7", "1:2:3:4:5:6:7::", "1::2:3:4:5:6:7",
		"2001:db8::1", "fe80::1%eth0", "::ffff:1.2.3.4", "64:ff9b::192.0.2.33",
		"fe80::1%1234567890abcde",
		"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
		"::1:2:3:4:5:6:7%1",
	}
	for _, form := range forms {
		t.Run(form, func(t *testing.T) {
			want := netip.MustParseAddr(form)
			input := []byte("x " + form + " y")
			segments := runE2E(t, input, rand.New(rand.NewSource(42))) //nolint:gosec // deterministic test seed
			found := false
			for _, seg := range segments {
				if seg.addr.IsValid() && seg.addr == want {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("form %q not emitted as valid %v; segments: %+v", form, want, segments)
			}
		})
	}
}
