package ipstream

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

// streamerDifferentialSeeds are the seed forms for FuzzStreamerDifferential:
// the deferred IPv4:port split shapes, 8-colon compressed forms, zoned forms,
// the zone-cap domain exclusion, embedded quads, poisoned multi-% tokens,
// delimited prose, plain and time-like forms, an oversized run exercising the
// regime gate, and the empty input.
var streamerDifferentialSeeds = []string{
	// IPv4:port shapes (the deferred split path).
	"1.2.3.4:80", "1.2.3.4::1", "999.1.1.1:80", "1.2.3.4:443 end",
	// 8-colon compressed forms.
	"::1:2:3:4:5:6:7", "1:2:3:4:5:6:7::", "1:2:3:4:5:6:7::%eth0",
	// Zoned forms.
	"fe80::1%eth0", "fe80::1%abc.def", "::1%1", "fe80::1%1234567890abcde",
	// Zone longer than the scanner's cap but inside a stable input: the
	// scanner's rejection is an intentional domain rule, so the '%'
	// exemption keeps the reverse check from failing on it.
	"::1%" + strings.Repeat("z", 20),
	// Oversized-zone token: netip-valid, scanner-rejected (total length over
	// the cap); exercises the regime gate.
	"fe80::1%1234567890abcdef",
	// Embedded quads.
	"::ffff:1.2.3.4", "64:ff9b::192.0.2.33",
	// Multi-% tokens (poisoned zone state).
	"fe80::1%a%b", "1.2.3.4%5%6",
	// Delimited prose.
	"from 219.139.230.2:38896: server name mismatch",
	// Plain forms and time-like rejections.
	"192.168.1.1", "::1", "0.0.0.0", "255.255.255.255", "00:00:00",
	// Oversized run: the regime gate skips the reverse check; the address
	// after the delimiter must still be found.
	strings.Repeat("a", maxTokenLen+1) + " 1.2.3.4",
	"",
}

// hasOversizedRun reports whether input contains a run of more than
// maxTokenLen consecutive token-capable bytes (charType != 0). Every token
// lives inside such a run, and every token continuation class is a subset of
// the charType != 0 set, so an oversized token implies a run over the cap:
// the gate never calls a genuinely unstable input stable. It can over-call
// (a long zone-terminated chain of small tokens has no oversized token),
// which only skips the reverse check — the conservative direction.
func hasOversizedRun(input []byte) bool {
	run := 0
	for _, c := range input {
		if charType[c] == 0 {
			run = 0
			continue
		}
		run++
		if run > maxTokenLen {
			return true
		}
	}
	return false
}

// runDifferential streams input through a fresh Streamer via deliver, flushes,
// and checks the segment stream against netip.ParseAddr:
//
//   - forward (all regimes): every segment emitted with a valid address must
//     satisfy netip.ParseAddr(raw) == addr — catches emit-path wiring bugs
//     (wrong zone index, wrong buffer assembly) that are chunk-invariant and
//     therefore invisible to FuzzChunkInvariantIPs and to the parser-level
//     differentials;
//   - reverse (chunk-stable regime only, stable == true): every emitted
//     segment that netip accepts and contains no '%' must be reported valid —
//     catches prefilter false negatives. Zoned segments are exempt because
//     the scanner's zone-length cap is an intentional domain rule.
//   - reconstruction: the concatenated raw segments equal the input.
//
// It returns the number of segments subjected to a netip comparison, so seed
// verification can prove the checks are not vacuous.
func runDifferential(t *testing.T, input []byte, stable bool, deliver func(s *Streamer)) int {
	t.Helper()
	checked := 0
	var raws strings.Builder
	s := NewStreamer(HandleFunc(func(raw []byte, addr netip.Addr) {
		raws.Write(raw) // copies: raw is valid only for the duration of the call
		if addr.IsValid() {
			if want, err := netip.ParseAddr(string(raw)); err != nil {
				t.Errorf("segment %q emitted valid %v, but netip rejects it: %v", raw, addr, err)
			} else if want != addr {
				t.Errorf("segment %q emitted %v, netip says %v", raw, addr, want)
			}
			checked++
			return
		}
		if stable && !bytes.ContainsRune(raw, '%') {
			if want, err := netip.ParseAddr(string(raw)); err == nil {
				t.Errorf("segment %q is a valid address per netip (%v) but was emitted invalid", raw, want)
			}
			checked++
		}
	}))
	deliver(s)
	s.Flush()
	if got := raws.String(); got != string(input) {
		t.Errorf("reconstruction: got %q, want %q", got, input)
	}
	return checked
}

// fuzzStreamerDifferential runs input through three deterministic chunkings:
// a single Write, a midpoint 2-way split, and byte-by-byte for short inputs.
// The chunkings are pure functions of the input, so counterexamples replay
// identically. Chunk-independence of the address sequence is
// FuzzChunkInvariantIPs' job; this target checks external truth per segment.
func fuzzStreamerDifferential(t *testing.T, input []byte) int {
	t.Helper()
	stable := !hasOversizedRun(input)
	checked := 0
	checked += runDifferential(t, input, stable, func(s *Streamer) {
		s.Write(input)
	})
	half := len(input) / 2
	checked += runDifferential(t, input, stable, func(s *Streamer) {
		s.Write(input[:half])
		s.Write(input[half:])
	})
	if len(input) <= 64 {
		checked += runDifferential(t, input, stable, func(s *Streamer) {
			for i := range input {
				s.Write(input[i : i+1])
			}
		})
	}
	return checked
}

// FuzzStreamerDifferential differentials the streamer's emitted segments
// against netip.ParseAddr and checks segment reconstruction under
// deterministic chunkings.
//
// Oracle split: the forward check runs in every regime; the reverse check
// (prefilter false negatives) runs only when the input has no oversized run,
// because overflow-regime segmentation is legitimately chunk-dependent.
// Chunk-independence of the address sequence remains FuzzChunkInvariantIPs'
// job; this target answers "is what the streamer reports actually true".
func FuzzStreamerDifferential(f *testing.F) {
	for _, s := range streamerDifferentialSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzStreamerDifferential(t, data)
	})
}

// TestCountTokenStructure_StopsDefensivelyAtDelimiter pins the defensive
// early return in countTokenStructure's default case. Its only callers
// (emitOverflowRun's split-remainder paths) pass finished tokens that cannot
// contain delimiters, so the branch is unreachable through Write. This test
// deliberately violates that contract to lock the behavior in: a delimiter
// stops the count instead of being misclassified as a token byte.
func TestCountTokenStructure_StopsDefensivelyAtDelimiter(t *testing.T) {
	// "1.2" is counted, then the space (charType 0) stops the scan: the
	// colon in the "3:4" tail must not be counted.
	dot, colon, maxRun, pct, colonRun := countTokenStructure([]byte("1.2 3:4"))
	if dot != 1 || colon != 0 || maxRun != 0 || pct != 0 || colonRun != 0 {
		t.Errorf("countTokenStructure(%q) = (dot=%d, colon=%d, maxRun=%d, pct=%d, colonRun=%d), want (1, 0, 0, 0, 0)",
			"1.2 3:4", dot, colon, maxRun, pct, colonRun)
	}
}
