package ipstream_test

import (
	"math/rand"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kibaamor/ipstream"
)

// oversizeRun is a run of IP characters longer than the maximum supported
// token length. 'a' is a hex character, so it is part of the IP-character
// class and starts an oversized candidate token.
var oversizeRun = strings.Repeat("a", maxTokenLen+1)

// chunkInvarianceCorpus covers the chunk-dependency classes this suite exists
// to catch. Every input is a whole stream; the 2-way tests compare it against
// every split of itself, and TestChunkInvarianceNWay enumerates up to 4 pieces.
func chunkInvarianceCorpus() []struct {
	name  string
	input string
} {
	return []struct {
		name  string
		input string
	}{
		// Oversized run followed by non-IP extension characters. The main scan
		// treats these as delimiters, so the overflow skip must reject them too
		// rather than absorbing them into the run.
		{"oversize_then_g", oversizeRun + "g1.2.3.4"},
		{"oversize_then_x", oversizeRun + "x1.2.3.4"},
		{"oversize_then_z", oversizeRun + "z1.2.3.4"},
		{"oversize_then_G", oversizeRun + "G1.2.3.4"},
		{"oversize_then_hyphen", oversizeRun + "-1.2.3.4"},
		{"oversize_then_underscore", oversizeRun + "_1.2.3.4"},
		{"oversize_then_tilde", oversizeRun + "~1.2.3.4"},
		// Characters outside every IP-character class: the main scan and the
		// overflow skip must both delimit on them.
		{"oversize_then_equals", oversizeRun + "=1.2.3.4"},
		{"oversize_then_space", oversizeRun + " 1.2.3.4"},
		{"oversize_then_dot", oversizeRun + ".1.2.3.4"},
		// A pending '%' must not narrow the token class: the second chunk
		// starts with ':'.
		{"leading_pct_before_loopback", "%::1"},
		{"pct_after_digits", "100%::1"},
		{"pct_after_hex_alpha", "x%::1"},
		{"pct_then_non_address", "%abc"},
		{"pct_then_digits", "%123"},
		// Zone continuation across a Write boundary.
		{"zone_split_eth0", "fe80::1%eth0 "},
		{"zone_split_dot", "fe80::1%abc.def "},
		{"zone_split_hyphen", "fe80::1%a-b "},
		{"zone_split_underscore", "fe80::1%a_b "},
		{"zone_then_colon", "fe80::1%eth0:1 "},
		// Time-like tokens: single-colon runs must stay non-IP in any chunking.
		{"time_like", "00:00:00"},
		{"time_like_spaced", " at 12:34:56 end"},
		// Tokens with more than one '%'.
		{"multi_pct", "fe80::1%a%b "},
		{"multi_pct_ipv4", "1.2.3.4%5%6"},
		{"multi_pct_trailing", "fe80::1%a%"},
		// IPv4:port boundary: the colon may end a chunk or start one, and the
		// address itself may span Write boundaries.
		{"ipv4_port_colon_end", "1.2.3.4:443"},
		{"ipv4_port_trailing_colon", "1.2.3.4:"},
		{"ipv4_port_double_colon", "1.2.3.4::1"},
		{"ipv4_port_invalid_prefix", "999.1.1.1:80"},
		{"ipv4_port_in_text", "from 219.139.230.2:38896 end"},
		// 8-colon compressed forms (7 explicit groups + one "::"): the
		// pre-filter bound used to be 7 and dropped both.
		{"eight_colon_leading", "::1:2:3:4:5:6:7 "},
		{"eight_colon_trailing", "1:2:3:4:5:6:7:: "},
		{"eight_colon_trailing_zoned", "1:2:3:4:5:6:7::%eth0 "},
		{"eight_colon_leading_zoned", "::1:2:3:4:5:6:7%1 "},
	}
}

// validAddrSeq returns the sequence of valid addresses reported for input when
// it is delivered as the given chunks.
func validAddrSeq(chunks ...string) []netip.Addr {
	var addrs []netip.Addr
	s := ipstream.NewStreamer(ipstream.HandleFunc(func(_ []byte, addr netip.Addr) {
		if addr.IsValid() {
			addrs = append(addrs, addr)
		}
	}))
	for _, c := range chunks {
		s.Write([]byte(c))
	}
	s.Flush()
	return addrs
}

func formatAddrSeq(addrs []netip.Addr) string {
	parts := make([]string, len(addrs))
	for i, a := range addrs {
		parts[i] = a.String()
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// assertChunkInvariant compares the whole-input result against every 2-way
// split of the same bytes.
func assertChunkInvariant(t *testing.T, name, input string) {
	t.Helper()
	want := validAddrSeq(input)

	for split := 1; split < len(input); split++ {
		got := validAddrSeq(input[:split], input[split:])
		if formatAddrSeq(got) != formatAddrSeq(want) {
			t.Errorf("%s: split at %d (%q | %q): addresses %s, want %s (whole input)",
				name, split, input[:split], input[split:], formatAddrSeq(got), formatAddrSeq(want))
			return
		}
	}
}

// assertChunkInvariantNWay compares the whole-input result against every way of
// cutting input into at most maxPieces pieces. Results must not depend on how many
// Write calls deliver the input, and a 2-way-only check cannot see a defect that
// needs three boundaries to surface.
func assertChunkInvariantNWay(t *testing.T, name, input string, maxPieces int) {
	t.Helper()
	want := validAddrSeq(input)
	inputLen := len(input)

	// pieces counts the chunks already formed; cuts holds the cut offsets chosen
	// so far. Recursion enumerates every cut subset of size 0..maxPieces-1, which
	// is exactly every chunking into at most maxPieces pieces.
	var walk func(from int, cuts []int, pieces int) bool
	walk = func(from int, cuts []int, pieces int) bool {
		chunks := make([]string, 0, len(cuts)+1)
		prev := 0
		for _, c := range cuts {
			chunks = append(chunks, input[prev:c])
			prev = c
		}
		chunks = append(chunks, input[prev:])

		if got := validAddrSeq(chunks...); formatAddrSeq(got) != formatAddrSeq(want) {
			t.Errorf("%s: %d-way split at %v (%q): addresses %s, want %s (whole input)",
				name, len(chunks), cuts, chunks, formatAddrSeq(got), formatAddrSeq(want))
			return false
		}
		if pieces >= maxPieces {
			return true
		}
		for c := from; c <= inputLen; c++ {
			if !walk(c, append(cuts, c), pieces+1) {
				return false
			}
		}
		return true
	}
	walk(0, nil, 1)
}

// --- Non-zone overflow at a non-IP byte ---

// TestOversizeRunEndsAtNonIPChar asserts the non-zone overflow semantics: an
// oversized run ends at the first byte outside the IP-character class, so the
// delimiter is reported separately and the following address is still found,
// regardless of where the chunk boundary falls.
func TestOversizeRunEndsAtNonIPChar(t *testing.T) {
	runs := []struct {
		input string
		want  []string // expected non-IP segmentation before the address
	}{
		{oversizeRun + "g1.2.3.4", []string{oversizeRun, "g"}},
		{oversizeRun + "-1.2.3.4", []string{oversizeRun, "-"}},
		{oversizeRun + "~1.2.3.4", []string{oversizeRun, "~"}},
		{oversizeRun + "=1.2.3.4", []string{oversizeRun, "="}},
	}

	for _, tc := range runs {
		t.Run(tc.input[len(oversizeRun):], func(t *testing.T) {
			whole := runChunks(tc.input)
			if got := formatAddrSeq(validAddrs(whole)); got != "[1.2.3.4]" {
				t.Fatalf("single Write: addresses %s, want [1.2.3.4] (calls %+v)", got, whole)
			}
			assertSegments(t, "single Write", whole, tc.want)

			// Split exactly at the end of the oversized run.
			split := runChunks(oversizeRun, tc.input[len(oversizeRun):])
			if got, want := formatAddrSeq(validAddrs(split)), formatAddrSeq(validAddrs(whole)); got != want {
				t.Fatalf("split at run boundary: addresses %s, want %s (single Write)", got, want)
			}

			// Also split inside the following address, which must join chunks.
			inner := oversizeRun + tc.input[len(oversizeRun):len(oversizeRun)+1]
			rest := tc.input[len(oversizeRun)+1:]
			splitInner := runChunks(inner, rest)
			if got, want := formatAddrSeq(validAddrs(splitInner)), formatAddrSeq(validAddrs(whole)); got != want {
				t.Fatalf("split inside following token: addresses %s, want %s (single Write)", got, want)
			}
		})
	}
}

// runChunks delivers chunks (or the whole input when given one chunk) and
// returns the recorded handler calls.
func runChunks(chunks ...string) []call {
	s, calls := newStreamer()
	for _, c := range chunks {
		s.Write([]byte(c))
	}
	s.Flush()
	return calls()
}

// assertSegments checks that the non-IP segments emitted before the first
// valid address match want, in order.
func assertSegments(t *testing.T, label string, calls []call, want []string) {
	t.Helper()
	var got []string
	for _, c := range calls {
		if c.addr.IsValid() {
			break
		}
		got = append(got, c.raw)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s: non-IP segmentation before the address = %q, want %q", label, got, want)
	}
}

// --- Overflow entered while a zone is pending ---

// TestZoneContextOverflowRun asserts chunk independence for the class where a
// run enters overflow while a zone is pending. These are the cases that the
// non-zone skip class could not resolve: ':' is inside ctIPChar but the main
// scan ends a pending zone on it, and non-hex letters are outside ctIPChar but
// the main scan accepts them in a zone.
func TestZoneContextOverflowRun(t *testing.T) {
	eth0Run := "::1%" + strings.Repeat("eth0", 15) + "e" // > maxTokenLen, zone live
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			// Zone context, hex tail: a second '%' after the run flips the
			// remainder out of zone context, leaving "::" to be re-scanned.
			name:  "zone_hex_then_percent_loopback",
			input: "%" + strings.Repeat("e", 62) + "::",
			want:  []string{"::"},
		},
		{
			// Non-zone overflow, then '%' and a compressed address.
			name:  "plain_overflow_then_percent_loopback",
			input: strings.Repeat("a", 62) + "%::",
			want:  []string{"::"},
		},
		{
			// Two '%' in the tail: the token carries two percent signs and
			// must not report an address, for any chunking.
			name:  "plain_overflow_then_two_percents",
			input: strings.Repeat("a", 62) + "%::%__",
			want:  []string{"::%__"},
		},
		{
			// Zone-context run ending in a '%' immediately before the split.
			name:  "zone_run_percent_before_address",
			input: "1%" + strings.Repeat("eth0", 15) + "_0f%.::",
			want:  []string{"::"},
		},
		{
			// Long zone run followed by a plain tail: no address at all.
			name:  "zone_run_without_address",
			input: eth0Run + "eth0 ",
			want:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := make([]netip.Addr, len(tt.want))
			for i, s := range tt.want {
				want[i] = mustAddr(s)
			}
			gotWhole := validAddrSeq(tt.input)
			if formatAddrSeq(gotWhole) != formatAddrSeq(want) {
				t.Fatalf("whole input: addresses %s, want %s (input %q)",
					formatAddrSeq(gotWhole), formatAddrSeq(want), tt.input)
			}
			for split := 1; split < len(tt.input); split++ {
				got := validAddrSeq(tt.input[:split], tt.input[split:])
				if formatAddrSeq(got) != formatAddrSeq(gotWhole) {
					t.Fatalf("split at %d (%q | %q): addresses %s, want %s",
						split, tt.input[:split], tt.input[split:],
						formatAddrSeq(got), formatAddrSeq(gotWhole))
				}
			}
		})
	}
}

// --- Zone continuation and percent handling ---

// TestZoneContinuationAcrossChunks pins zone continuation to exact addresses
// for every split point, so widening the token class cannot have silently
// changed how a zone assembles.
func TestZoneContinuationAcrossChunks(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"zone_split_eth0", "fe80::1%eth0 ", "fe80::1%eth0"},
		{"zone_split_dot", "fe80::1%abc.def ", "fe80::1%abc.def"},
		{"zone_split_hyphen", "fe80::1%a-b ", "fe80::1%a-b"},
		{"zone_split_underscore", "fe80::1%a_b ", "fe80::1%a_b"},
		{"zone_digit", "fe80::1%1 ", "fe80::1%1"},
		{"zone_tilde", "fe80::1%a~b ", "fe80::1%a~b"},
		{"zone_then_colon", "fe80::1%eth0:1 ", "fe80::1%eth0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := mustAddr(tt.want)
			for split := 1; split < len(tt.input); split++ {
				got := validAddrSeq(tt.input[:split], tt.input[split:])
				if formatAddrSeq(got) != formatAddrSeq([]netip.Addr{want}) {
					t.Errorf("split at %d (%q | %q): addresses %s, want [%s]",
						split, tt.input[:split], tt.input[split:], formatAddrSeq(got), want)
					return
				}
			}
		})
	}
}

// TestSecondPercentRejectedForEveryChunking pins that a token carrying two '%'
// characters reports no address, no matter where the chunk boundary falls.
func TestSecondPercentRejectedForEveryChunking(t *testing.T) {
	inputs := []string{
		"fe80::1%a%b ",
		"fe80::1%a%",
		"1.2.3.4%5%6",
		"::1%% ",
	}

	for _, input := range inputs {
		t.Run(input, func(t *testing.T) {
			if got := validAddrSeq(input); len(got) != 0 {
				t.Fatalf("single Write: addresses %s, want none", formatAddrSeq(got))
			}
			for split := 1; split < len(input); split++ {
				got := validAddrSeq(input[:split], input[split:])
				if len(got) != 0 {
					t.Errorf("split at %d (%q | %q): addresses %s, want none",
						split, input[:split], input[split:], formatAddrSeq(got))
					return
				}
			}
		})
	}
}

// --- Exhaustive chunking enumeration ---

func TestChunkInvariance(t *testing.T) {
	for _, tc := range chunkInvarianceCorpus() {
		t.Run(tc.name, func(t *testing.T) {
			assertChunkInvariant(t, tc.name, tc.input)
		})
	}
}

// TestChunkInvarianceNWay extends the property to more than two chunks. Results
// must not depend on how many Write calls deliver the input, but every other test
// here that compares detected addresses splits only in two, as does
// FuzzChunkInvariantIPs, so a defect needing three boundaries would pass them all.
//
// The corpus is enumerated exhaustively into 1..4 pieces. Cost is bounded by the
// corpus entries being short: the worst entry is 70 bytes (oversizeRun plus an
// eight-byte tail), and its 1- to 4-piece chunkings number 64,824 (empty chunks
// included), each one a single pass over the input.
func TestChunkInvarianceNWay(t *testing.T) {
	for _, tc := range chunkInvarianceCorpus() {
		t.Run(tc.name, func(t *testing.T) {
			assertChunkInvariantNWay(t, tc.name, tc.input, 4)
		})
	}
}

// TestChunkInvarianceExactExpectations pins the fixed corpus to the addresses
// the scanner must report, so a chunking-independent but wrong result cannot pass.
func TestChunkInvarianceExactExpectations(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "oversize_then_g",
			input: oversizeRun + "g1.2.3.4",
			want:  []string{"1.2.3.4"},
		},
		{
			name:  "oversize_then_hyphen",
			input: oversizeRun + "-1.2.3.4",
			want:  []string{"1.2.3.4"},
		},
		{
			name:  "leading_pct_before_loopback",
			input: "%::1",
			want:  []string{"::1"},
		},
		{
			name:  "pct_after_digits",
			input: "100%::1",
			want:  []string{"::1"},
		},
		{
			name:  "pct_then_non_address",
			input: "%abc",
			want:  nil,
		},
		{
			name:  "zone_split_eth0",
			input: "fe80::1%eth0 ",
			want:  []string{"fe80::1%eth0"},
		},
		{
			name:  "zone_then_colon",
			input: "fe80::1%eth0:1 ",
			want:  []string{"fe80::1%eth0"},
		},
		{
			name:  "multi_pct",
			input: "fe80::1%a%b ",
			want:  nil,
		},
		{
			name:  "time_like",
			input: "00:00:00",
			want:  nil,
		},
		{
			name:  "ipv4_port_colon_end",
			input: "1.2.3.4:443",
			want:  []string{"1.2.3.4"},
		},
		{
			name:  "ipv4_port_trailing_colon",
			input: "1.2.3.4:",
			want:  []string{"1.2.3.4"},
		},
		{
			name:  "ipv4_port_double_colon",
			input: "1.2.3.4::1",
			want:  []string{"1.2.3.4", "::1"},
		},
		{
			name:  "ipv4_port_invalid_prefix",
			input: "999.1.1.1:80",
			want:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := make([]netip.Addr, len(tt.want))
			for i, s := range tt.want {
				want[i] = mustAddr(s)
			}
			got := validAddrSeq(tt.input)
			if formatAddrSeq(got) != formatAddrSeq(want) {
				t.Fatalf("addresses %s, want %s", formatAddrSeq(got), formatAddrSeq(want))
			}
			assertChunkInvariant(t, tt.name, tt.input)
		})
	}
}

// --- Long percent runs ---

// TestLongPercentRuns covers oversized runs carrying far more '%' than the zone
// state distinguishes, so the saturating counters must not wrap back to a
// non-zone read (see maxPctCount). Every one of these runs is longer than
// maxTokenLen, so the run itself is always non-IP and the address after it
// must be found for every chunking.
func TestLongPercentRuns(t *testing.T) {
	for _, n := range []int{1, 2, 3, 255, 256, 257, 511, 512, 768} {
		input := oversizeRun + strings.Repeat("%", n) + "::1.2.3.4"
		name := "pct_" + strconv.Itoa(n)
		t.Run(name, func(t *testing.T) {
			if got := formatAddrSeq(validAddrSeq(input)); got != "[::102:304]" {
				t.Fatalf("whole input: addresses %s, want [::102:304]", got)
			}
			assertChunkInvariant(t, name, input)
		})
	}
}

// --- Reconstruction invariant ---

// TestReconstructInvariantRandomChunking asserts that emitted segments
// concatenate back to the original bytes under random chunking. It guards
// segment emission independently of address detection: it fails when a segment
// is dropped, duplicated, or reordered, even if the addresses found are right.
func TestReconstructInvariantRandomChunking(t *testing.T) {
	// Alphabet mixes IP characters, zone characters, bytes outside every
	// class, and NUL.
	alphabet := []byte{
		'0', '1', '9', 'a', 'f', 'g', 'z', 'G', 'Z',
		'.', ':', '%', '-', '_', '~', ' ', '\t', '\n', '=', 0x00, '/', ',',
	}
	rnd := rand.New(rand.NewSource(0x5eed)) //nolint:gosec // deterministic test seed

	for iter := range 500 {
		n := rnd.Intn(120)
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = alphabet[rnd.Intn(len(alphabet))]
		}
		input := string(buf)

		// Random chunk boundaries, including empty chunks.
		var chunks []string
		for off := 0; off < len(input); {
			size := rnd.Intn(9) // 0..8
			end := min(off+size, len(input))
			chunks = append(chunks, input[off:end])
			off = end
		}

		s, calls := newStreamer()
		for _, c := range chunks {
			s.Write([]byte(c))
		}
		s.Flush()

		if got := reconstruct(calls()); got != input {
			t.Fatalf("iteration %d: reconstructed %q, want %q (chunks %q)", iter, got, input, chunks)
		}
	}
}

// deliveryResult captures one chunked delivery: the valid addresses reported
// and the concatenated raw segments (for the reconstruction check).
type deliveryResult struct {
	addrs []netip.Addr
	raws  strings.Builder
}

// runDelivery streams chunks through a fresh Streamer and flushes, capturing
// the reported valid addresses and a copy of every raw segment.
func runDelivery(chunks ...string) deliveryResult {
	var res deliveryResult
	s := ipstream.NewStreamer(ipstream.HandleFunc(func(raw []byte, addr netip.Addr) {
		res.raws.Write(raw) // copies: raw is valid only for the duration of the call
		if addr.IsValid() {
			res.addrs = append(res.addrs, addr)
		}
	}))
	for _, c := range chunks {
		s.Write([]byte(c))
	}
	s.Flush()
	return res
}

// fuzzChunkInvariant compares whole-input detection against every 2-way split
// of the same bytes, with two oracles: the valid-address sequence (detection)
// and the reconstruction invariant (concatenated raw segments equal the
// input). Segment boundaries themselves are not compared across chunkings:
// overflow-regime segmentation of non-IP bytes is legitimately chunk-dependent.
func fuzzChunkInvariant(t *testing.T, input []byte) {
	t.Helper()
	want := runDelivery(string(input))

	for split := 0; split <= len(input); split++ {
		got := runDelivery(string(input[:split]), string(input[split:]))
		if formatAddrSeq(got.addrs) != formatAddrSeq(want.addrs) {
			t.Fatalf("split at %d of %q: addresses %s, want %s (whole input)",
				split, input, formatAddrSeq(got.addrs), formatAddrSeq(want.addrs))
		}
		if gotRaw := got.raws.String(); gotRaw != string(input) {
			t.Fatalf("split at %d of %q: reconstruction %q, want %q",
				split, input, gotRaw, input)
		}
	}
}

// --- Fuzzing ---

func FuzzChunkInvariantIPs(f *testing.F) {
	for _, tc := range chunkInvarianceCorpus() {
		f.Add([]byte(tc.input))
	}
	f.Add([]byte(oversizeRun + "g1.2.3.4"))
	f.Add([]byte(oversizeRun + "-::1"))
	f.Add([]byte(oversizeRun + "eth0 ::1%eth0"))
	f.Add([]byte("from 219.139.230.2:38896: server name mismatch"))
	f.Add([]byte("1.2.3.4::443"))
	// Runs that enter overflow while a zone is pending. Without these seeds the
	// corpus is zone-blind, and only mutation would reach the case where the
	// overflow skip has to follow a live zone instead of the plain IP class:
	// ':' sits inside ctIPChar but ends a pending zone, and non-hex letters sit
	// outside ctIPChar but continue one.
	f.Add([]byte("%" + strings.Repeat("e", 62) + "::"))
	f.Add([]byte("::1%" + strings.Repeat("eth0", 15) + "::"))
	f.Fuzz(func(t *testing.T, input []byte) {
		fuzzChunkInvariant(t, input)
	})
}
