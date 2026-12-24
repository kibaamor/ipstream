// Package ipstream scans byte streams and emits IP address and non-IP segments.
//
// The public API is stable: backward-incompatible changes will only be made
// in a new major version (v2+).
//
// # Examples
//
// See [ExampleNewStreamer] for a basic usage example.
package ipstream

import (
	"bytes"
	"io"
	"net/netip"
	"slices"
)

const (
	minIPv4Len = 7  // 0.0.0.0
	maxIPv4Len = 15 // 255.255.255.255
	minIPv6Len = 2  // ::
	maxIPv6Len = 45 // ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255

	// Linux allows interface names up to 15 bytes (IFNAMSIZ=16 including NUL).
	maxIPv6ZoneLen = 15

	// An empty zone is rejected, so the shortest zoned form is "::%1": the
	// address, the '%' separator, then at least one zone byte.
	minIPv6WithZoneLen = minIPv6Len + 1 + 1
	maxIPv6WithZoneLen = maxIPv6Len + 1 + maxIPv6ZoneLen

	// maxTokenLen is the longest scanner-supported IP spelling.
	// Any candidate token longer than this is immediately rejected as overflow.
	maxTokenLen = maxIPv6WithZoneLen

	// maxPctCount is the largest '%' count the scanner distinguishes, because the
	// zone state is only ever "no '%'", "one '%'" or "two or more". Both the main
	// scan's pctCount and the overflow skip's overflowPct saturate here so that
	// neither can wrap: an unsaturated uint8 counter reaching 256 would read 0
	// again, and the scan would treat a poisoned token as non-zone text. The two
	// counters must saturate at the same value, otherwise the overflow skip stops
	// agreeing with the main scan about where a run ends.
	maxPctCount = 2

	// maxStructCount saturates dotCount and colonCount for the same reason
	// maxPctCount saturates pctCount: an oversized run of 256 dots or colons
	// would wrap either uint8 counter back to 0, and the deferred IPv4:port
	// split gates (colonCount >= 1, dotCount >= 3) would then read "no
	// structure" and silently drop a splittable prefix. Completed tokens are
	// at most maxTokenLen (61) bytes and can never reach this cap, so their
	// counts stay exact; oversized runs saturate here and the gates stay
	// correct at any run length.
	maxStructCount = 255
)

// Handler receives each emitted segment from the Streamer.
//
// When addr.IsValid() is true, raw was successfully parsed as an IP address and
// addr holds the result. When addr.IsValid() is false (zero netip.Addr), raw is
// a non-IP segment (delimiters, malformed candidates, or oversized text).
//
// raw is valid only for the duration of the call. It may alias the slice passed
// to Streamer.Write, or a buffer the Streamer reuses for a later token, so a
// Handler that keeps raw past the call must copy it.
//
// Handle must not call back into the Streamer that is scanning it: the token
// counters and the carrier are live for the duration of the call.
//
// Segments arrive in input order. Concatenating every raw value in the order it
// was reported reproduces the input exactly, including the bytes that belong to
// no address.
type Handler interface {
	Handle(raw []byte, addr netip.Addr)
}

// HandleFunc adapts a plain function to the Handler interface.
type HandleFunc func(raw []byte, addr netip.Addr)

// Handle calls the underlying function f with the segment bytes and parsed address.
func (f HandleFunc) Handle(raw []byte, addr netip.Addr) {
	f(raw, addr)
}

// Streamer scans byte streams for IPv4 and IPv6 addresses.
//
// After the final Write, call Flush to emit any trailing partial token.
// The Streamer can continue receiving Write calls after Flush.
//
// Streamer is not safe for concurrent use. Each goroutine must use its own
// Streamer instance or provide external synchronization.
type Streamer struct {
	h           Handler
	carrier     []byte
	dotCount    uint8
	colonCount  uint8
	pctCount    uint8
	colonRun    uint8
	maxColonRun uint8
	overflowing bool
	overflowPct uint8
}

// resetTokenState clears every per-token field. A new per-token counter has to
// be added to the Streamer struct, to this reset, and to both the local snapshot
// and the write-back inside Write. The snapshot is the one that is easy to miss:
// without it the counter stays stale for the next token.
func (s *Streamer) resetTokenState() {
	s.dotCount = 0
	s.colonCount = 0
	s.pctCount = 0
	s.colonRun = 0
	s.maxColonRun = 0
	s.overflowing = false
	s.overflowPct = 0
}

// NewStreamer creates a new Streamer with the provided segment handler.
func NewStreamer(h Handler) *Streamer {
	return &Streamer{
		h:       h,
		carrier: make([]byte, 0, maxTokenLen),
	}
}

// overflowMask returns the character class the overflow skip must accept for the
// zone state recorded in overflowPct. It mirrors the main scan's switch: with no
// '%' seen the plain IP class applies, one '%' opens zone text, and two or more
// revert to the non-zone hex/dot/percent class because a second '%' poisons the
// token. ':' is absent from both zone states because the main scan ends a pending
// zone on it.
func overflowMask(pct uint8) byte {
	switch pct {
	case 0:
		return ctIPChar
	case 1:
		return ctIPv6ZoneChar | ctPct
	default:
		return ctHex | ctDot | ctPct
	}
}

// Write scans the byte slice p and emits complete segments (IP addresses and
// non-IP runs) to the Handler as they are identified.
func (s *Streamer) Write(p []byte) {
	tbl := &charType
	pLen := len(p)

	// --- Overflow path: the current run exceeded maxTokenLen. ---
	// Skip the remainder of the run. If a delimiter ends it inside this
	// chunk, reset state and continue normally; if the chunk ends first,
	// stay in overflow mode so the next Write resumes the skip.
	//
	// The skip class follows the zone state that was live when the run
	// exceeded maxTokenLen; overflowMask documents the class each state maps
	// to and why. The state is kept in s.overflowPct rather than pctCount,
	// and both counters saturate at maxPctCount: see the overflowPct field
	// comment and maxPctCount for why each is needed here.
	//
	// The check sits outside the per-segment loop because the branch is
	// entered at most once per Write: overflowing is only set by the scan
	// path when i == pLen, which ends the loop. Testing the flag per segment
	// would add a load and a test to every segment for a branch that can
	// only fire on the first. The pLen > 0 guard keeps an empty Write a
	// no-op.
	if s.overflowing && pLen > 0 {
		i := 0
		_ = p[pLen-1] //nolint:gosec // bounds-check hint, index guarded by pLen > 0
		// The class is hoisted out of the loop: it changes only when a '%'
		// advances the zone state (at most twice per run), so the per-byte
		// cost stays a load and a test instead of a switch on a field.
		mask := overflowMask(s.overflowPct)
		for i < pLen {
			cType := tbl[p[i]]
			if cType&mask == 0 {
				break
			}
			if cType == ctPct && s.overflowPct < maxPctCount {
				// A second '%' moves the run out of zone context exactly
				// where the main scan would stop treating it as a zone.
				s.overflowPct++
				mask = overflowMask(s.overflowPct)
			}
			i++
		}

		// If we found a delimiter before exhausting p, the overflow run ended.
		if i < pLen {
			s.resetTokenState()
		}

		if i > 0 {
			_ = p[i-1] //nolint:gosec // G602: false positive, guarded by the enclosing i > 0 check
			s.h.Handle(p[:i], netip.Addr{})
			p = p[i:]
		}
	}

	for pLen = len(p); pLen > 0; pLen = len(p) {

		// --- Non-IP batching path: the first byte of p is a delimiter. ---

		// tokenCharMask holds the characters that keep the current token alive: a
		// byte with no bit here is batched as non-IP text instead.
		tokenCharMask := ctIPChar
		if s.pctCount > 0 {
			// Inside a zone the mask widens: non-hex letters and the other zone
			// characters become token bytes, and ':' and '%' must reach the main
			// scan instead of being batched as delimiters. The main scan resolves
			// them, ending the zone on ':' and counting '%' so a second one is
			// rejected in emitToken. Treating either as a delimiter would make the
			// token boundary depend on where the Write boundary fell: with
			// pctCount carried across Write calls, a '%' at the end of one chunk
			// would make the ':' starting the next chunk look like a delimiter,
			// so "100%" + "::1" would lose the address that a single Write of
			// "100%::1" finds.
			tokenCharMask = ctIPv6ZoneChar | ctColon | ctPct
		}

		if tbl[p[0]]&tokenCharMask == 0 {
			if len(s.carrier) > 0 {
				s.emitToken(s.carrier, s.dotCount, s.colonCount, s.maxColonRun, s.pctCount)
				s.carrier = s.carrier[:0]
				// emitToken ends with resetTokenState, so pctCount - and with it
				// tokenCharMask - was stale when p[0] was classified above. Restart
				// the outer loop so p[0] is re-classified under the state the
				// carrier's resolution left behind. The next iteration cannot
				// take this branch again because the carrier is now empty.
				continue
			}

			i := 1
			_ = p[pLen-1] // bounds check hint
			for i < pLen && tbl[p[i]]&tokenCharMask == 0 {
				i++
			}

			_ = p[i-1] // bounds check hint
			s.h.Handle(p[:i], netip.Addr{})
			p = p[i:]
			continue
		}

		dotCount := s.dotCount
		colonCount := s.colonCount
		pctCount := s.pctCount
		colonRun := s.colonRun
		maxColonRun := s.maxColonRun

		// --- Main IP-character scanning loop ---
		// At this point, p[0] is either an IP character (digits, hex, dot, colon,
		// percent) or we are in zone context and p[0] is a zone character.
		i := 0
		_ = p[pLen-1] // bounds check hint
		for ; i < pLen; i++ {
			switch cType := tbl[p[i]]; {
			case cType&(ctDigit|ctHexAlpha) != 0:
				// Hex character (0-9, a-f, A-F): valid in both address and zone.
				colonRun = 0
			case pctCount == 1 && cType&(ctNonHexAlpha|ctDot|ctOtherIPv6ZoneChar) != 0:
				// Zone character when inside a zone (pctCount == 1):
				// non-hex letters (g-z, G-Z), dots, and other zone chars (_, -, ~).
				// dots in a zone are NOT counted toward the address dotCount.
				colonRun = 0
			case cType == ctDot:
				// Dot character: counted as address structure.
				// In zone context (pctCount == 1), dots are handled by the zone-char
				// branch above instead of here, so zone dots don't inflate dotCount.
				// Saturated: see maxStructCount.
				if dotCount < maxStructCount {
					dotCount++
				}
				colonRun = 0
			case cType == ctPct:
				// Percent character: the IPv6 zone delimiter. Only one % is
				// valid; tokens with pctCount >= 2 are rejected in emitToken.
				// The count saturates at maxPctCount; see maxPctCount for why.
				if pctCount < maxPctCount {
					pctCount++
				}
				colonRun = 0
			case pctCount == 0 && cType == ctColon:
				// Colon character: only counted when outside a zone (pctCount == 0).
				// Colons inside a zone portion fall through to the else/break below.
				// This means zone text like "eth0:1" is NOT supported; the colon in
				// zone portion acts as a delimiter and terminates the token.
				//
				// IPv4:port boundary: colons are counted like any other token byte
				// here; the split decision is deferred to emitToken (token end),
				// keeping this loop free of call sites.
				// Saturated: see maxStructCount.
				if colonCount < maxStructCount {
					colonCount++
				}
				colonRun++
				if colonRun > maxColonRun {
					maxColonRun = colonRun
				}
			default:
				goto scanDone
			}
		}
	scanDone:

		s.dotCount = dotCount
		s.colonCount = colonCount
		s.pctCount = pctCount
		s.colonRun = colonRun
		s.maxColonRun = maxColonRun

		switch {

		// Total candidate bytes (carrier + new) exceed maxTokenLen.
		case len(s.carrier)+i > maxTokenLen:
			pctAtOverflow := pctCount

			// Inline O(1) gate before the cold split check: a splittable run
			// must contain a colon, hold at least the three dots of an IPv4
			// prefix, and start with a digit. The vast majority of oversized
			// runs fail the gate and take the original emit path below with
			// no call at all; only runs that could carry a split pay for the
			// noinline helper.
			first := p[0]
			if len(s.carrier) > 0 {
				first = s.carrier[0]
			}
			if s.colonCount >= 1 && s.dotCount >= 3 && charType[first]&ctDigit != 0 {
				s.emitOverflowRun(p[:i], pctAtOverflow, i == pLen)
			} else {
				// Emit carrier bytes first to preserve handler order.
				if len(s.carrier) > 0 {
					s.h.Handle(s.carrier, netip.Addr{})
					s.carrier = s.carrier[:0]
				}
				s.h.Handle(p[:i], netip.Addr{})
				s.resetTokenState()
				s.overflowPct = pctAtOverflow
				if i == pLen {
					// The entire p chunk was consumed. If no delimiter was found,
					// subsequent bytes in the next Write belong to the same
					// oversized run -> enter overflow mode.
					s.overflowing = true
				}
				// If i < pLen, a delimiter was found at position i. State was
				// reset, so the next loop iteration will process p[i:]
				// normally (the delimiter will be handled in the non-IP
				// batching path).
			}

		// A delimiter broke the scan loop (i < pLen means p[i] is a delimiter).
		// The bytes in p[0:i] form a complete token.
		case i < pLen:
			if len(s.carrier) == 0 {
				if i > 0 {
					s.emitToken(p[:i], s.dotCount, s.colonCount, s.maxColonRun, s.pctCount)
				}
			} else {
				s.carrier = append(s.carrier, p[:i]...)
				s.emitToken(s.carrier, s.dotCount, s.colonCount, s.maxColonRun, s.pctCount)
				s.carrier = s.carrier[:0]
			}
			// p[i] is a delimiter; it will be handled in the next loop iteration
			// by the non-IP batching path.

		// The entire p was consumed by the scan loop (i == pLen).
		// No delimiter was found -> the token crosses a Write boundary.
		default:
			// The scan consumed all of p, so i == pLen: appending the
			// whole slice is equivalent to append(p[:i]...) and needs no
			// bounds check.
			s.carrier = append(s.carrier, p...)
		}

		p = p[i:]
	}
}

// emitOverflowRun handles an oversized token run (carrier + scanned exceed
// maxTokenLen): it applies the deferred IPv4:port split, emits the prefix when
// one is found, and reports the remainder (or the whole run) as non-IP, setting
// the overflow state when the run ends the chunk.
//
// The split logic is a separate noinline function so it stays out of Write's
// code layout and register budget: Write is called per chunk and its scan and
// batching loops must not pay for cold-path code, even though this case fires
// at most once per segment.
//
//go:noinline
func (s *Streamer) emitOverflowRun(scanned []byte, pctAtOverflow uint8, chunkEnd bool) {
	// Zone state live at the moment the run exceeded maxTokenLen.
	// Captured before resetTokenState clears pctCount, because the
	// overflow skip needs it to end the run where the main scan would.
	// Deferred IPv4:port split. An oversized run may still begin with a
	// valid IPv4 followed by a colon, so apply the same first-colon rule
	// here before discarding it. Cold path: the split candidates may
	// span both buffers, so they are assembled in a fresh slice.
	// Same O(1) necessary conditions as emitToken's split check: a
	// colon-less, dot-poor, or non-digit-initial run cannot carry a
	// splittable prefix. The token's first byte lives in the carrier
	// when the run spans a Write boundary.
	var splitAddr netip.Addr
	var prefix, rest []byte
	split := false
	var first byte
	if len(s.carrier) > 0 {
		first = s.carrier[0]
	} else {
		// The case implies carrier+scanned > maxTokenLen, so an empty carrier
		// guarantees a non-empty scanned run.
		first = scanned[0]
	}
	if s.colonCount >= 1 && s.dotCount >= 3 && charType[first]&ctDigit != 0 {
		if cArr := bytes.IndexByte(s.carrier[:min(len(s.carrier), maxIPv4Len+1)], ':'); cArr >= 0 {
			cand := s.carrier[:cArr]
			if len(cand) >= minIPv4Len && len(cand) <= maxIPv4Len {
				if addr, ok := parseIPv4Fast(cand); ok {
					recordParseIPv4Fast(true)
					splitAddr, prefix = addr, cand
					rest = append(append([]byte{}, s.carrier[cArr:]...), scanned...)
					split = true
				}
			}
		} else if cP := bytes.IndexByte(scanned[:min(len(scanned), maxIPv4Len+1)], ':'); cP >= 0 {
			cand := append(append([]byte{}, s.carrier...), scanned[:cP]...)
			if len(cand) >= minIPv4Len && len(cand) <= maxIPv4Len {
				if addr, ok := parseIPv4Fast(cand); ok {
					recordParseIPv4Fast(true)
					splitAddr, prefix = addr, cand
					rest = scanned[cP:]
					split = true
				}
			}
		}
	}

	if split {
		s.h.Handle(prefix, splitAddr)
		switch {
		case len(rest) > maxTokenLen:
			// The remainder is itself oversized: report it as non-IP and
			// keep the overflow state.
			s.h.Handle(rest, netip.Addr{})
			s.carrier = s.carrier[:0]
			s.resetTokenState()
			s.overflowPct = pctAtOverflow
			if chunkEnd {
				s.overflowing = true
			}
		case chunkEnd:
			// The remainder fits in a token but reaches the chunk end: carry
			// it so the next Write continues the token. Emitting it here
			// would split the token across Write boundaries and make
			// results chunk-dependent.
			s.carrier = append(s.carrier[:0], rest...)
			s.dotCount, s.colonCount, s.maxColonRun, s.pctCount, s.colonRun = countTokenStructure(rest)
			s.overflowing = false
		default:
			// A delimiter follows: the remainder is a complete token. It
			// starts with the split colon, so it can never split again.
			dot, colon, maxRun, pct, _ := countTokenStructure(rest)
			s.emitToken(rest, dot, colon, maxRun, pct)
			s.carrier = s.carrier[:0]
		}
	} else {
		// Emit carrier bytes first to preserve handler order.
		if len(s.carrier) > 0 {
			s.h.Handle(s.carrier, netip.Addr{})
			s.carrier = s.carrier[:0]
		}
		s.h.Handle(scanned, netip.Addr{})
		s.resetTokenState()
		s.overflowPct = pctAtOverflow
		if chunkEnd {
			// The entire p chunk was consumed. If no delimiter was found,
			// subsequent bytes in the next Write belong to the same
			// oversized run -> enter overflow mode.
			s.overflowing = true
		}
		// If chunkEnd is false, a delimiter was found at the end of scanned.
		// State was reset, so the caller's next loop iteration will process
		// the rest normally (the delimiter will be handled in the non-IP
		// batching path).
	}
}

// Flush emits any pending token and resets token state, leaving the Streamer
// ready for more Write calls. A pending token that forms a complete address at
// the end of the input is emitted with a valid Addr; anything else is emitted as
// a non-IP segment.
func (s *Streamer) Flush() {
	if s.overflowing {
		// In overflow mode, the oversized bytes were already emitted.
		// Just reset so the Streamer can process new input cleanly.
		s.resetTokenState()
		return
	}
	if len(s.carrier) > 0 {
		// The carrier holds a token that had no delimiter after it, so Write
		// held it back for the next call. Emit it now and let emitToken decide:
		// a complete address is reported as valid (input ending in "1.2.3.4"),
		// and anything else as a non-IP segment (input ending in "192.168").
		// Either way the emitted bytes are exactly the buffered bytes, so the
		// reconstruction invariant survives the flush.
		s.emitToken(s.carrier, s.dotCount, s.colonCount, s.maxColonRun, s.pctCount)
		s.carrier = s.carrier[:0]
	}
}

// Writer returns an io.Writer that delegates to the Streamer's Write method.
// The returned writer always returns len(p), nil.
func (s *Streamer) Writer() io.Writer {
	return writer{s: s}
}

type writer struct {
	s *Streamer
}

func (w writer) Write(p []byte) (int, error) {
	w.s.Write(p)
	return len(p), nil
}

// emitToken reports raw to the Handler together with the address it parsed, or
// with a zero Addr when raw is not a valid IP. The token counters describe raw
// and are passed in so the same body processes both whole tokens (the
// scanner's counts) and split remainders (recomputed counts). Each call emits
// one or more segments and ends by resetting token state.
//
// IPv4:port boundary: a colon following a complete IPv4 address starts a port
// suffix ("1.2.3.4:80" reports "1.2.3.4"). A splittable token must contain a
// colon, its prefix must hold the three dots of a valid IPv4, and - because a
// valid IPv4 starts with a digit - the token's first byte must be a digit. All
// three are O(1) necessary conditions, so tokens failing any of them skip the
// split scan entirely. The first colon is the only possible split point: once
// a colon is inside the prefix, the prefix contains ':' and parseIPv4Fast
// rejects it. On a successful split the prefix is emitted and the remainder -
// which starts with the split colon, so its first byte is ':' and the digit
// gate rejects it - is re-processed once with recomputed counters. One split
// level keeps total work linear.
func (s *Streamer) emitToken(raw []byte, dotCount, colonCount, maxColonRun, pctCount uint8) {
	if colonCount >= 1 && dotCount >= 3 && charType[raw[0]]&ctDigit != 0 {
		// Bound the colon search at maxIPv4Len+1: a valid IPv4 prefix is at
		// most maxIPv4Len bytes, so a colon beyond that cannot start a split.
		if c := bytes.IndexByte(raw[:min(len(raw), maxIPv4Len+1)], ':'); c >= 0 {
			prefix := raw[:c]
			if len(prefix) >= minIPv4Len && len(prefix) <= maxIPv4Len {
				addr, ok := parseIPv4Fast(prefix)
				recordParseIPv4Fast(ok)
				if ok {
					s.h.Handle(prefix, addr)
					rest := raw[c:]
					dot, colon, maxRun, pct, _ := countTokenStructure(rest)
					s.emitToken(rest, dot, colon, maxRun, pct)
					return
				}
			}
		}
	}
	var ok bool
	var addr netip.Addr

	if colonCount == 0 {
		// IPv4 requires:
		//   - exactly 3 dots (dotCount)
		//   - no '%' character (pctCount == 0)
		//   - length between minIPv4Len (7) and maxIPv4Len (15)
		//   - first and last bytes must be digits
		tbl := &charType
		rawLen := len(raw)
		if pctCount == 0 && dotCount == 3 &&
			rawLen >= minIPv4Len && rawLen <= maxIPv4Len &&
			(tbl[raw[0]]&ctDigit) != 0 && (tbl[raw[rawLen-1]]&ctDigit) != 0 {
			addr, ok = parseIPv4Fast(raw)
			recordParseIPv4Fast(ok)
		}
	} else if pctIdx, admitted := admitIPv6Token(raw, dotCount, colonCount, pctCount, maxColonRun); admitted {
		addr, ok = parseIPv6Fast(raw, pctIdx)
		recordParseIPv6Fast(ok)
	}

	s.h.Handle(raw, addr)
	s.resetTokenState()
}

// admitIPv6Token reports whether the scanner admits raw to parseIPv6Fast and,
// for zoned tokens, the index of the '%' zone separator within raw. It is the
// single source of the IPv6 admission conditions shared by emitToken and the
// differential oracle's replica (admittedForParser in
// ipv6_parse_internal_test.go), so a change here cannot silently diverge from
// what FuzzParseIPv6Fast verifies.
//
// The structure counters are passed in by the caller: emitToken passes the
// scan loop's counts; the test replica passes its countStructure mirror's
// counts (countStructure's comment explains why production
// countTokenStructure cannot substitute there).
func admitIPv6Token(raw []byte, dotCount, colonCount, pctCount, maxColonRun uint8) (pctIdx int, admitted bool) {
	tbl := &charType
	rawLen := len(raw)

	switch {
	case colonCount == 0:
		return -1, false // IPv4 branch: parseIPv6Fast is not involved.
	case pctCount == 0:
		// IPv6 (no zone) requires:
		//   - 2-8 colons (the full range of possible IPv6 colon counts: an
		//     uncompressed address has 7, and 7 explicit groups plus one "::"
		//     compression reach 8, as in "::1:2:3:4:5:6:7" and
		//     "1:2:3:4:5:6:7::")
		//   - maxColonRun <= 2 (only "::" is valid; ":::" is not)
		//   - either 0 dots (pure hex IPv6) or 3 dots (IPv4-mapped tail like ::ffff:1.2.3.4)
		//   - length between minIPv6Len (2) and maxIPv6Len (45)
		//   - first byte must be hex-digit or colon (not dot or %)
		//   - last byte must be hex-digit or colon (not dot or %)
		//   - without dots, all-single-colon tokens (maxColonRun==1) with !=7 colons
		//     are never valid IPv6 (e.g. time-format "00:00:00")
		if colonCount >= 2 && colonCount <= 8 && maxColonRun <= 2 &&
			(dotCount == 0 || dotCount == 3) &&
			rawLen >= minIPv6Len && rawLen <= maxIPv6Len &&
			(tbl[raw[0]]&ctHexOrColon) != 0 && (tbl[raw[rawLen-1]]&ctHexOrColon) != 0 &&
			(dotCount != 0 || maxColonRun != 1 || colonCount == 7) {
			// Conservative pre-filter for the IPv4-mapped shape: with exactly
			// three dots, netip accepts them only inside the trailing dotted
			// quad (the bytes after the last colon). If that tail is not a
			// valid IPv4, the token cannot parse, so skip the call. The filter
			// is conservative by construction: it only skips tokens that could
			// not parse, never the reverse.
			if dotCount != 3 || dottedTailValid(raw) {
				return -1, true
			}
			return -1, false
		}
		return -1, false
	case pctCount == 1:
		// IPv6 with zone requires the same structural checks as plain IPv6:
		//   - 2-8 colons, maxColonRun <= 2
		//   - 0 or 3 dots
		//   - first byte must be hex-digit or colon
		//   - last byte must match ctIPv6ZoneChar, that is
		//     tbl[raw[rawLen-1]]&ctIPv6ZoneChar != 0 (hex, non-hex-alpha, dot, or
		//     other zone char like _, -, ~)
		//   - without dots, all-single-colon tokens (maxColonRun==1) with !=7 colons
		//     are never valid IPv6 (e.g. time-format "00:00:00")
		if colonCount >= 2 && colonCount <= 8 && maxColonRun <= 2 &&
			(dotCount == 0 || dotCount == 3) &&
			rawLen >= minIPv6WithZoneLen && rawLen <= maxIPv6WithZoneLen &&
			(tbl[raw[0]]&ctHexOrColon) != 0 && (tbl[raw[rawLen-1]]&ctIPv6ZoneChar) != 0 &&
			(dotCount != 0 || maxColonRun != 1 || colonCount == 7) {

			// Locate the '%' separator: backward from rawLen-2, because the
			// zone needs at least one byte after '%', down to minIPv6Len,
			// where the shortest zoned form "::%1" places it.
			pctIdx := rawLen - 2
			for pctIdx >= minIPv6Len && raw[pctIdx] != '%' {
				pctIdx--
			}

			if pctIdx >= minIPv6Len &&
				// pctIdx <= rawLen-2 holds by construction: the backward
				// search starts at rawLen-2 and only decrements. Stating
				// it lets the compiler prove the raw[pctIdx-1] and
				// raw[pctIdx+1] accesses below are in bounds.
				pctIdx <= rawLen-2 &&
				pctIdx >= rawLen-maxIPv6ZoneLen-1 &&
				(tbl[raw[pctIdx-1]]&ctHexOrColon) != 0 &&
				(tbl[raw[pctIdx+1]]&ctIPv6ZoneChar) != 0 {
				return pctIdx, true
			}
			return -1, false
		}
		return -1, false
	}
	// pctCount >= 2: a second '%' poisons the token (see maxPctCount): no
	// admission branch applies, so the token is never admitted.
	return -1, false
}

// parseIPv6Fast parses a token that the scanner's structural pre-filter has
// admitted as an IPv6 candidate, with or without a zone. pctIdx is the index
// of the '%' zone separator within raw, or -1 when the token has no zone.
//
// It replicates netip.ParseAddr's acceptance and result for every input the
// pre-filter admits, minus netip's overhead that the scanner has already made
// redundant: the up-front '%' scan (pctIdx is known), per-digit range chains
// and overflow checks (a 4-digit cap bounds the accumulator), error boxing
// (a bool return), and the zone split. The embedded IPv4 quad reuses
// parseIPv4Fast, whose acceptance matches netip's parseIPv4Fields on the
// digit/dot/colon inputs a scanned token can contain. Zone strings go through
// Addr.WithZone, so zone canonicalization matches netip exactly.
//
// Equivalence is guarded by differential testing against netip.ParseAddr over
// generated and corpus tokens; any change here must keep that suite green.
func parseIPv6Fast(raw []byte, pctIdx int) (netip.Addr, bool) {
	addrEnd := len(raw)
	if pctIdx >= 0 {
		addrEnd = pctIdx
	}
	s := raw[:addrEnd]
	n := len(s)

	var ip [16]byte
	i := 0         // bytes of ip filled so far
	ellipsis := -1 // byte offset in ip where the "::" zero run starts; -1 none
	pos := 0

	// Leading "::".
	if n >= 2 && s[0] == ':' && s[1] == ':' {
		ellipsis = 0
		pos = 2
	}

	for i < 16 && pos < n {
		// One hex group: 1-4 digits.
		groupStart := pos
		var acc uint32
		digitCount := 0
		for pos < n {
			c := s[pos]
			cType := charType[c]
			if cType&ctHex == 0 {
				break
			}
			v := int(c & 0x0F)
			if cType&ctHexAlpha != 0 {
				v += 9
			}
			acc = acc<<4 | uint32(v)
			digitCount++
			pos++
			if digitCount > 4 {
				return netip.Addr{}, false
			}
		}
		if digitCount == 0 {
			return netip.Addr{}, false
		}
		// acc <= 0xFFFF is guaranteed by the 4-digit cap.

		// Digits followed by '.': an embedded IPv4 quad. The digits already
		// scanned are the quad's first octet, so the quad is parsed from
		// groupStart, matching netip's tail handling.
		if pos < n && s[pos] == '.' {
			if ellipsis < 0 && i != 12 {
				return netip.Addr{}, false
			}
			if i+4 > 16 {
				return netip.Addr{}, false
			}
			qaddr, qok := parseIPv4Fast(s[groupStart:n])
			if !qok {
				return netip.Addr{}, false
			}
			q := qaddr.As4()
			copy(ip[i:i+4], q[:])
			i += 4
			pos = n // the quad consumes the rest of the address part
			break
		}

		ip[i] = byte(acc >> 8)
		ip[i+1] = byte(acc) //nolint:gosec // loop condition i < 16 and even i give i+1 <= 15
		i += 2

		if pos == n {
			break
		}
		if s[pos] != ':' {
			return netip.Addr{}, false
		}
		pos++
		if pos == n {
			return netip.Addr{}, false // a colon must be followed by more
		}
		if s[pos] == ':' {
			if ellipsis >= 0 {
				return netip.Addr{}, false // multiple ::
			}
			ellipsis = i
			pos++
		}
	}

	// The address is full but bytes remain: trailing garbage.
	if i >= 16 && pos < n {
		return netip.Addr{}, false
	}

	// Expand the ellipsis, or reject a full address that still has one.
	if i < 16 {
		if ellipsis < 0 {
			return netip.Addr{}, false
		}
		zeros := 16 - i
		for j := i - 1; j >= ellipsis; j-- {
			ip[j+zeros] = ip[j]
		}
		// Only [ellipsis, i) holds stale group bytes; everything at or above
		// i was never written (ip starts zeroed), so the zero-fill shrinks to
		// the overlap. For a lone leading "::" (i == 0) it is empty.
		clearEnd := min(ellipsis+zeros, i)
		clear(ip[ellipsis:clearEnd])
	} else if ellipsis >= 0 {
		return netip.Addr{}, false
	}

	addr := netip.AddrFrom16(ip)
	if pctIdx >= 0 {
		addr = addr.WithZone(string(raw[pctIdx+1:]))
	}
	return addr, true
}

// dottedTailValid reports whether the trailing dotted quad of raw - the bytes
// after its last colon - is a valid IPv4 address. It is the conservative
// pre-filter of emitToken's IPv6 branch: netip accepts dots only inside the
// trailing 32-bit quad, so a token with exactly three dots whose tail after
// the last colon is not a valid IPv4 can never parse, and skipping netip for
// it avoids the error-path heap allocation. raw must be a finished token. A
// token without a colon yields false; that cannot reach this helper (the IPv6
// branch requires colonCount >= 2), but it is the safe answer for any other
// caller.
func dottedTailValid(raw []byte) bool {
	for i, c := range slices.Backward(raw) {
		if c == ':' {
			_, ok := parseIPv4Fast(raw[i+1:])
			recordParseIPv4Fast(ok)
			return ok
		}
	}
	return false
}

// parseIPv4Fast parses a dotted-decimal IPv4 address from a byte slice. It
// returns the parsed address and true on success, or a zero address and false
// on failure.
//
// Validation rules:
//   - Exactly 4 dot-separated octets.
//   - No leading zeroes (e.g., "01.2.3.4" is rejected).
//   - Each octet is in the range 0-255.
//   - No trailing content after the fourth octet.
func parseIPv4Fast(raw []byte) (netip.Addr, bool) {
	n := len(raw)

	if n < minIPv4Len || n > maxIPv4Len {
		return netip.Addr{}, false
	}

	var ip [4]byte
	i := 0

	// octet 0
	{
		d := raw[i] - '0'
		if d > 9 {
			return netip.Addr{}, false
		}
		v := int(d)
		i++

		if raw[i] != '.' {
			d = raw[i] - '0'
			if d > 9 || v == 0 {
				return netip.Addr{}, false
			}
			v = v*10 + int(d)
			i++

			if raw[i] != '.' {
				d = raw[i] - '0'
				if d > 9 {
					return netip.Addr{}, false
				}
				v = v*10 + int(d)
				if v > 255 {
					return netip.Addr{}, false
				}
				i++

				if raw[i] != '.' {
					return netip.Addr{}, false
				}
			}
		}

		ip[0] = byte(v) //nolint:gosec // v is range-checked to 0-255 above
		i++
	}

	// octet 1
	{
		d := raw[i] - '0'
		if d > 9 {
			return netip.Addr{}, false
		}
		v := int(d)
		i++

		if raw[i] != '.' {
			d = raw[i] - '0'
			if d > 9 || v == 0 {
				return netip.Addr{}, false
			}
			v = v*10 + int(d)
			i++

			if raw[i] != '.' {
				d = raw[i] - '0'
				if d > 9 {
					return netip.Addr{}, false
				}
				v = v*10 + int(d)
				if v > 255 {
					return netip.Addr{}, false
				}
				i++

				if i >= n || raw[i] != '.' {
					return netip.Addr{}, false
				}
			}
		}

		ip[1] = byte(v) //nolint:gosec // v is range-checked to 0-255 above
		i++
	}

	// octet 2
	{
		if i >= n {
			return netip.Addr{}, false
		}
		d := raw[i] - '0'
		if d > 9 {
			return netip.Addr{}, false
		}
		v := int(d)
		i++

		if i < n && raw[i] != '.' {
			d = raw[i] - '0'
			if d > 9 || v == 0 {
				return netip.Addr{}, false
			}
			v = v*10 + int(d)
			i++

			if i < n && raw[i] != '.' {
				d = raw[i] - '0'
				if d > 9 {
					return netip.Addr{}, false
				}
				v = v*10 + int(d)
				if v > 255 {
					return netip.Addr{}, false
				}
				i++

				if i >= n || raw[i] != '.' {
					return netip.Addr{}, false
				}
			}
		}

		ip[2] = byte(v) //nolint:gosec // v is range-checked to 0-255 above
		i++
	}

	// octet 3
	{
		if i >= n {
			return netip.Addr{}, false
		}
		d := raw[i] - '0'
		if d > 9 {
			return netip.Addr{}, false
		}
		v := int(d)
		i++

		if i < n && raw[i] != '.' {
			d = raw[i] - '0'
			if d > 9 || v == 0 {
				return netip.Addr{}, false
			}
			v = v*10 + int(d)
			i++

			if i < n && raw[i] != '.' {
				d = raw[i] - '0'
				if d > 9 {
					return netip.Addr{}, false
				}
				v = v*10 + int(d)
				if v > 255 {
					return netip.Addr{}, false
				}
				i++
			}
		}

		if i != n {
			return netip.Addr{}, false
		}
		ip[3] = byte(v) //nolint:gosec // v is range-checked to 0-255 above
	}

	return netip.AddrFrom4(ip), true
}

// countTokenStructure recomputes the scanner's token counters for b, which must
// hold a finished token with no delimiters (a split remainder). The case order
// mirrors the main scan loop exactly, including the zone-context rules: dots
// inside a zone do not count toward dotCount, and colons are counted only
// outside a zone. It also returns the trailing colon run, so a carried
// remainder can resume the scan's run tracking at the next Write.
func countTokenStructure(b []byte) (dotCount, colonCount, maxColonRun, pctCount, colonRun uint8) {
	for _, c := range b {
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
		default:
			// A delimiter cannot occur inside a finished token; stop
			// defensively rather than miscount.
			return dotCount, colonCount, maxColonRun, pctCount, colonRun
		}
	}
	return dotCount, colonCount, maxColonRun, pctCount, colonRun
}
