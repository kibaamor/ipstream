package ipstream

import (
	"math/rand"
	"net/netip"
	"testing"
)

// --- Parser seed forms ---

// parseIPv6SeedForms are tokens on which parseIPv6Fast and netip.ParseAddr
// must agree unconditionally: valid IPv6 spellings (compression at every
// position, embedded tails, zones, boundary lengths) and invalid IPv6-like
// shapes. IPv4-only tokens and empty-zone tokens ("fe80::1%") are excluded:
// the former belong to parseIPv4Fast's contract, and the latter never reach
// the parser (the pre-filter rejects them), so their netip results are not
// part of this contract.
var parseIPv6SeedForms = []string{
	// Unspecified, loopback, and full forms.
	"::", "::1", "::0", "0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:1",
	"1:2:3:4:5:6:7:8", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	"2001:db8:85a3:0:0:8a2e:370:7334", "2001:0db8:85a3::8a2e:370:7334",
	// Compression at every position, including the 8-colon forms.
	"::1:2:3:4:5:6:7", "1:2:3:4:5:6:7::", "1::2:3:4:5:6:7", "1:2::4:5:6:7",
	"1:2:3::6:7:8", "1:2:3:4::7:8", "1:2:3:4:5::8", "1:2:3:4:5:6::",
	"::2:3:4:5:6:7:8", "1::", "1::8", "2001:db8::1", "fe80::1",
	"FE80::ABCD", "2001:DB8::ABCD",
	// Embedded IPv4 tails.
	"::ffff:1.2.3.4", "::1.2.3.4", "::ffff:0:1.2.3.4", "64:ff9b::192.0.2.33",
	"1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:255.255.255.255", "::ffff:255.255.255.255",
	"::ffff:0.0.0.0", "1::1.2.3.4", "::1:2:3.4.5.6",
	"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
	// Invalid shapes.
	"1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8",
	"1:2:3:4:5:6:7:8:9:10", "1:::2", ":::", "12345::", "::12345::1",
	"1:2:3:4:5:6:7:8:1.2.3.4", "1:2:3:4:5:1.2.3.4", "1:2:3:4:5:6:1.2.3",
	"::ffff:1.2.3.4.5", "::ffff:999.1.1.1", "::ffff:01.2.3.4", "::ffff:1.2.3.",
	"::ffff:1.2.3.4:", "1.2.3.4:5:6", "1:2:3:4:5:6:7::8", "::ffff:1.2.3",
	"00000:1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:12345", "::%1",
	"1:2:3:4:5:6:7::8.1.2.3", "1:2:3:4:5:6:7",
	// Zoned forms.
	"fe80::1%1", "fe80::1%eth0", "FE80::ABCD%ABC.DEF", "fe80::1%abc.def",
	"::1%1", "1::2%a-b_c~d", "fe80::1%1234567890abcde", "fe80::1%1234567890abcdef",
	"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255%1234567890abcde",
	"::ffff:1.2.3.4%zone", "1:2:3:4:5:6:7::%eth0", "::1:2:3:4:5:6:7%1",
	"1:2:3:4:5:6:7:8%1",
}

// pctIndexOf locates the '%' separator the way emitToken does: backward from
// len-2 down to minIPv6Len. It returns -1 when the token has no '%'.
func pctIndexOf(raw []byte) int {
	pctIdx := len(raw) - 2
	for pctIdx >= minIPv6Len && raw[pctIdx] != '%' {
		pctIdx--
	}
	if pctIdx >= 0 && raw[pctIdx] == '%' {
		return pctIdx
	}
	return -1
}

func TestParseIPv6Fast_SeedForms(t *testing.T) {
	for _, form := range parseIPv6SeedForms {
		raw := []byte(form)
		gotAddr, gotOK := parseIPv6Fast(raw, pctIndexOf(raw))
		wantAddr, wantErr := netip.ParseAddr(form)
		if gotOK != (wantErr == nil) {
			t.Errorf("parseIPv6Fast(%q): ok = %v, netip err = %v", form, gotOK, wantErr)
			continue
		}
		if gotOK && gotAddr != wantAddr {
			t.Errorf("parseIPv6Fast(%q) = %v, want %v", form, gotAddr, wantAddr)
		}
	}
}

// --- Differential harness ---

// countStructure mirrors the main scan loop's counter logic over a token that
// the scanner would keep intact (no delimiter-induced splits). The counter
// names match the production Streamer fields verbatim so the conditions in
// admittedForParser can be read line-for-line against emitToken.
func countStructure(raw []byte) (dotCount, colonCount, pctCount, maxColonRun int) {
	colonRun := 0
	for _, c := range raw {
		cType := charType[c]
		switch {
		case cType&(ctDigit|ctHexAlpha) != 0:
			colonRun = 0
		case pctCount == 1 && cType&(ctNonHexAlpha|ctDot|ctOtherIPv6ZoneChar) != 0:
			colonRun = 0
		case cType == ctDot:
			dotCount++
			colonRun = 0
		case cType == ctPct:
			if pctCount < maxPctCount {
				pctCount++
			}
			colonRun = 0
		case pctCount == 0 && cType == ctColon:
			colonCount++
			colonRun++
			if colonRun > maxColonRun {
				maxColonRun = colonRun
			}
		}
	}
	return dotCount, colonCount, pctCount, maxColonRun
}

// admittedForParser replicates emitToken's admission conditions: it reports
// whether the scanner would hand this token to parseIPv6Fast, and with which
// pctIdx. It mirrors the production conditions exactly; the end-to-end
// differential property test is the backstop against replication drift.
func admittedForParser(raw []byte) (bool, int) {
	if len(raw) == 0 {
		return false, -1
	}
	dotCount, colonCount, pctCount, maxColonRun := countStructure(raw)
	rawLen := len(raw)
	tbl := &charType

	switch {
	case colonCount == 0:
		return false, -1 // IPv4 branch: parseIPv6Fast is not involved.
	case pctCount == 0:
		ok := colonCount >= 2 && colonCount <= 8 && maxColonRun <= 2 &&
			(dotCount == 0 || dotCount == 3) &&
			rawLen >= minIPv6Len && rawLen <= maxIPv6Len &&
			(tbl[raw[0]]&ctHexOrColon) != 0 && (tbl[raw[rawLen-1]]&ctHexOrColon) != 0 &&
			(dotCount != 0 || maxColonRun != 1 || colonCount == 7)
		if !ok {
			return false, -1
		}
		if dotCount == 3 && !dottedTailValid(raw) {
			return false, -1
		}
		return true, -1
	case pctCount == 1:
		pctIdx := rawLen - 2
		for pctIdx >= minIPv6Len && raw[pctIdx] != '%' {
			pctIdx--
		}
		ok := colonCount >= 2 && colonCount <= 8 && maxColonRun <= 2 &&
			(dotCount == 0 || dotCount == 3) &&
			rawLen >= minIPv6WithZoneLen && rawLen <= maxIPv6WithZoneLen &&
			(tbl[raw[0]]&ctHexOrColon) != 0 && (tbl[raw[rawLen-1]]&ctIPv6ZoneChar) != 0 &&
			(dotCount != 0 || maxColonRun != 1 || colonCount == 7)
		if !ok {
			return false, -1
		}
		if pctIdx < minIPv6Len ||
			pctIdx < rawLen-maxIPv6ZoneLen-1 ||
			(tbl[raw[pctIdx-1]]&ctHexOrColon) == 0 ||
			(tbl[raw[pctIdx+1]]&ctIPv6ZoneChar) == 0 {
			return false, -1
		}
		return true, pctIdx
	}
	return false, -1
}

// diffOne compares parseIPv6Fast against netip.ParseAddr for a token the
// pre-filter admits. Tokens the pre-filter rejects are skipped: the parser
// is never called on them, and their netip results are not part of the
// contract.
func diffOne(t *testing.T, raw []byte) {
	t.Helper()
	admitted, pctIdx := admittedForParser(raw)
	if !admitted {
		return
	}
	gotAddr, gotOK := parseIPv6Fast(raw, pctIdx)
	wantAddr, wantErr := netip.ParseAddr(string(raw))
	if gotOK != (wantErr == nil) {
		t.Errorf("admission mismatch for %q: parser ok=%v, netip err=%v", raw, gotOK, wantErr)
		return
	}
	if gotOK && gotAddr != wantAddr {
		t.Errorf("addr mismatch for %q: parser=%v, netip=%v", raw, gotAddr, wantAddr)
	}
}

// --- Corpus differential ---

// ipv6DifferentialSeeds is the committed seed corpus for the differential:
// valid forms (all compression positions, embedded tails, zones, boundary
// lengths), then invalid forms (rejections and scanner domain exclusions),
// including the 8-colon regression forms.
var ipv6DifferentialSeeds = []string{
	// Valid forms.
	"::",
	"::1",
	"::0",
	"0:0:0:0:0:0:0:0",
	"0:0:0:0:0:0:0:1",
	"1:2:3:4:5:6:7:8",
	"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	"2001:db8:85a3:0:0:8a2e:370:7334",
	"2001:0db8:85a3::8a2e:370:7334",
	"::1:2:3:4:5:6:7",
	"1:2:3:4:5:6:7::",
	"1::2:3:4:5:6:7",
	"1:2::4:5:6:7",
	"1:2:3::6:7:8",
	"1:2:3:4::7:8",
	"1:2:3:4:5::8",
	"1:2:3:4:5:6::",
	"::2:3:4:5:6:7:8",
	"1::",
	"1::8",
	"2001:db8::1",
	"fe80::1",
	"FE80::ABCD",
	"2001:DB8::ABCD",
	"::ffff:1.2.3.4",
	"::1.2.3.4",
	"::ffff:0:1.2.3.4",
	"64:ff9b::192.0.2.33",
	"1:2:3:4:5:6:1.2.3.4",
	"1:2:3:4:5:6:255.255.255.255",
	"::ffff:255.255.255.255",
	"::ffff:0.0.0.0",
	"1::1.2.3.4",
	"::1:2:3.4.5.6",
	"fe80::1%1",
	"fe80::1%eth0",
	"FE80::ABCD%ABC.DEF",
	"fe80::1%abc.def",
	"::1%1",
	"1::2%a-b_c~d",
	"fe80::1%1234567890abcde",
	"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255%1234567890abcde",
	"::ffff:1.2.3.4%zone",
	"1:2:3:4:5:6:7::%eth0",
	"::1:2:3:4:5:6:7%1",
	"1:2:3:4:5:6:7:8%1",
	"::%1",
	// Invalid forms (rejections and scanner domain exclusions).
	"1:2:3:4:5:6:7:8:9",
	"1:2:3:4:5:6:7:8::",
	"::1:2:3:4:5:6:7:8",
	"1:::2",
	":::",
	"12345::",
	"::12345::1",
	"1:2:3:4:5:6:7:8:1.2.3.4",
	"1:2:3:4:5:1.2.3.4",
	"1:2:3:4:5:6:1.2.3",
	"::ffff:1.2.3.4.5",
	"::ffff:999.1.1.1",
	"::ffff:01.2.3.4",
	"::ffff:1.2.3.",
	"::ffff:1.2.3.4:",
	"1.2.3.4:5:6",
	"1:2:3:4:5:6:7::8",
	"::ffff:1.2.3",
	"00000:1:2:3:4:5:6:7",
	"1:2:3:4:5:6:7:8:12345",
	"fe80::1%1234567890abcdef",
	"fe80::1%abcdefabcdefabcd",
	"::ffff:0:1.2.3.4.5",
	"1:2:3:4:5:6:7:8:9:10",
	"1:2:3:4:5:6:7::8.1.2.3",
}

// TestIPv6DifferentialCorpus differentials every admitted entry of the
// seed corpus against netip.ParseAddr.
func TestIPv6DifferentialCorpus(t *testing.T) {
	checked := 0
	for i, token := range ipv6DifferentialSeeds {
		raw := []byte(token)
		if admitted, _ := admittedForParser(raw); admitted {
			checked++
		}
		diffOne(t, raw)
		if t.Failed() {
			t.Fatalf("stopping after first failure at corpus index %d (%q)", i, token)
		}
	}
	if checked == 0 {
		t.Fatal("corpus contained no admitted tokens; the differential is vacuous")
	}
	t.Logf("corpus differential complete; admitted tokens checked: %d", checked)
}

// --- Generated differential ---

// validTemplates are known-good shapes; genMutatedToken perturbs them so the
// corpus mixes near-valid tokens (accept-path coverage) with invalid ones
// (reject-path coverage). Parity with netip must hold in both directions.
var validTemplates = []string{
	"1:2:3:4:5:6:7:8",
	"::1",
	"2001:db8::1",
	"::ffff:1.2.3.4",
	"::1:2:3:4:5:6:7",
	"1:2:3:4:5:6:7::",
	"fe80::1%eth0",
	"64:ff9b::192.0.2.33",
	"1::2:3:4:5:6:7",
	"0:0:0:0:0:0:0:0",
	"1:2:3:4:5:6:1.2.3.4",
	"2001:0db8:85a3:0000:0000:8a2e:0370:7334",
	"::ffff:0:1.2.3.4",
	"1:2::4:5:6:7",
}

const mutateAlphabet = "0123456789abcdefABCDEF:._%gGzZ_-~xyzXYZ"

func genMutatedToken(rnd *rand.Rand) []byte {
	b := []byte(validTemplates[rnd.Intn(len(validTemplates))])
	mutationCount := 1 + rnd.Intn(3)
	for m := 0; m < mutationCount && len(b) > 0; m++ {
		switch rnd.Intn(3) {
		case 0: // replace a byte
			b[rnd.Intn(len(b))] = mutateAlphabet[rnd.Intn(len(mutateAlphabet))]
		case 1: // insert a byte
			pos := rnd.Intn(len(b) + 1)
			b = append(b, 0)
			copy(b[pos+1:], b[pos:])
			b[pos] = mutateAlphabet[rnd.Intn(len(mutateAlphabet))]
		case 2: // delete a byte
			pos := rnd.Intn(len(b))
			b = append(b[:pos], b[pos+1:]...)
		}
	}
	return b
}

// genToken builds a random scanner-intact candidate: an address part over
// {hex, ':', '.'} optionally followed by '%' and a zone part over
// {hex, non-hex alpha, '_', '-', '~', '.'}.
func genToken(rnd *rand.Rand) []byte {
	var b []byte
	addrLen := rnd.Intn(40) // 0..39
	for range addrLen {
		switch rnd.Intn(10) {
		case 0, 1, 2, 3:
			b = append(b, byte(rnd.Intn(10)+'0')) //nolint:gosec // digit-biased; value < 256
		case 4, 5, 6:
			b = append(b, "abcdefABCDEF"[rnd.Intn(12)])
		case 7, 8:
			b = append(b, ':')
		case 9:
			b = append(b, '.')
		}
	}
	if rnd.Intn(4) == 0 { // ~25% get a zone
		b = append(b, '%')
		zoneLen := rnd.Intn(18) // 0..17 (includes empty and too-long zones)
		const zoneChars = "0123456789abcdefABCDEFghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ_.-~"
		for range zoneLen {
			b = append(b, zoneChars[rnd.Intn(len(zoneChars))])
		}
	}
	return b
}

// TestIPv6DifferentialRandom runs the generated differential at scale
// (3M iterations, ~650k admitted tokens): mixed mutation and random
// generation, every admitted token compared against netip.ParseAddr on
// accept/reject and address value.
func TestIPv6DifferentialRandom(t *testing.T) {
	rnd := rand.New(rand.NewSource(20261222)) //nolint:gosec // deterministic test seed
	checked := 0
	for i := range 3000000 {
		var raw []byte
		if i%3 == 0 {
			raw = genMutatedToken(rnd)
		} else {
			raw = genToken(rnd)
		}
		if len(raw) == 0 {
			continue
		}
		if admitted, _ := admittedForParser(raw); admitted {
			checked++
		}
		diffOne(t, raw)
		if t.Failed() {
			t.Fatalf("stopping after first failure (checked=%d)", checked)
		}
	}
	t.Logf("random differential complete; admitted tokens checked: %d", checked)
}

// --- Fuzz target ---

// FuzzParseIPv6Fast differentials the parser against netip.ParseAddr over
// fuzzer-generated tokens. Tokens the pre-filter rejects are skipped (the
// parser is never called on them); admitted tokens must match netip on
// accept/reject and address value, including zones.
//
// Campaign protocol: before a release, run `make fuzz-ipv6` with a long
// FUZZ_TIME (hours, not seconds) on a quiet machine. Any divergence or
// crash found must be fixed before the release; add the crashing input to
// ipv6DifferentialSeeds so the deterministic corpus test guards it
// permanently.
func FuzzParseIPv6Fast(f *testing.F) {
	seeds := []string{
		"::", "::1", "1:2:3:4:5:6:7:8", "::1:2:3:4:5:6:7", "1:2:3:4:5:6:7::",
		"1::2:3:4:5:6:7", "2001:db8::1", "::ffff:1.2.3.4", "64:ff9b::192.0.2.33",
		"fe80::1%eth0", "fe80::1%1", "::1%1", "fe80::1%abc.def",
		"1:2:3:4:5:6:1.2.3.4", "::ffff:0:1.2.3.4", "1:2:3:4:5:6:7:8:9",
		"1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8", "12345::", "::12345::1",
		"1:::2", ":::", "::ffff:999.1.1.1", "::ffff:1.2.3.4.5", "::%1",
		"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
		"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255%1234567890abcde",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		admitted, pctIdx := admittedForParser(data)
		if !admitted {
			return
		}
		gotAddr, gotOK := parseIPv6Fast(data, pctIdx)
		wantAddr, wantErr := netip.ParseAddr(string(data))
		if gotOK != (wantErr == nil) {
			t.Fatalf("admission mismatch for %q: parser ok=%v, netip err=%v", data, gotOK, wantErr)
		}
		if gotOK && gotAddr != wantAddr {
			t.Fatalf("addr mismatch for %q: parser=%v, netip=%v", data, gotAddr, wantAddr)
		}
	})
}
