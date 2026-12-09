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
	"io"
	"net/netip"
	"unsafe"
)

const (
	minIPv4Len = 7  // 0.0.0.0
	maxIPv4Len = 15 // 255.255.255.255
	minIPv6Len = 2  // ::
	maxIPv6Len = 45 // ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255

	// linux allows interface names up to 15 bytes (IFNAMSIZ=16 including NUL).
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
	// overflowPct records the pctCount that was live when the current run
	// exceeded maxTokenLen. It selects the skip class on the overflow path
	// (see the overflow branch in Write) and is kept separate from pctCount,
	// which must be 0 there so following bytes scan as non-zone. Like pctCount
	// it saturates at maxPctCount, so the two stay in lockstep for any number of
	// '%' characters.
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
	ct := &charType

	for pl := len(p); pl > 0; pl = len(p) {

		// --- Overflow path: the current run exceeded maxTokenLen. ---
		// Skip the remainder of the run. If a delimiter ends it inside this
		// chunk, reset state and continue normally; if the chunk ends first,
		// stay in overflow mode so the next Write resumes the skip.
		//
		// The skip class is the class the main scan accepts for the zone state
		// that was live when the run exceeded maxTokenLen (s.overflowPct):
		//
		//   overflowPct == 0 -> ctIPChar
		//   overflowPct == 1 -> ctIPv6ZoneChar | ctPct
		//   overflowPct >= 2 -> ctHex | ctDot | ctPct
		//
		// ':' is excluded from both zone states: the main scan ends a pending
		// zone on it (its colon case requires pctCount == 0), so absorbing ':'
		// would end the run later than the main scan would. Non-hex letters are
		// excluded once pctCount >= 2, because their main-scan branch requires
		// pctCount == 1. Dot stays accepted at >= 2 because the main scan's dot
		// case is not guarded by pctCount.
		//
		// This state is recorded in overflowPct rather than reusing pctCount:
		// pctCount must read 0 here so the bytes following the run are scanned
		// as non-zone text (otherwise "g1.2.3.4" after an oversized run would
		// lose "1.2.3.4", which is the behaviour this path exists to preserve).
		// Both counters saturate at maxPctCount, so no number of '%' characters
		// can wrap the skip back to a class the main scan would not have used.
		if s.overflowing {
			i := 0
			_ = p[pl-1] // bounds check hint
			// The class is hoisted out of the loop: it changes only when a '%'
			// advances the zone state (at most twice per run), so the per-byte
			// cost stays a load and a test instead of a switch on a field.
			mask := overflowMask(s.overflowPct)
			for i < pl {
				c := ct[p[i]]
				if c&mask == 0 {
					break
				}
				if c == ctPct && s.overflowPct < maxPctCount {
					// A second '%' moves the run out of zone context exactly
					// where the main scan would stop treating it as a zone.
					s.overflowPct++
					mask = overflowMask(s.overflowPct)
				}
				i++
			}

			// If we found a delimiter before exhausting p, the overflow run ended.
			if i < pl {
				s.resetTokenState()
			}

			// Emit the consumed overflow bytes as a non-IP segment.
			if i > 0 {
				_ = p[i-1] // bounds check hint
				s.h.Handle(p[:i], netip.Addr{})
				p = p[i:]
				continue
			}
		}

		// --- Non-IP batching path: the first byte of p is a delimiter. ---

		// ctTokenChar holds the characters that keep the current token alive: a
		// byte with no bit here is batched as non-IP text instead.
		ctTokenChar := ctIPChar
		if s.pctCount > 0 {
			// Inside a zone the mask widens: non-hex letters and the other zone
			// characters become token bytes, and ':' and '%' must reach the main
			// scan instead of being batched as delimiters. The main scan resolves
			// them, ending the zone on ':' and counting '%' so a second one is
			// rejected in tryParse. Treating either as a delimiter would make the
			// token boundary depend on where the Write boundary fell: with
			// pctCount carried across Write calls, a '%' at the end of one chunk
			// would make the ':' starting the next chunk look like a delimiter,
			// so "100%" + "::1" would lose the address that a single Write of
			// "100%::1" finds.
			ctTokenChar = ctIPv6ZoneChar | ctColon | ctPct
		}

		if ct[p[0]]&ctTokenChar == 0 {
			if len(s.carrier) > 0 {
				s.tryParse(s.carrier)
				s.carrier = s.carrier[:0]
				// tryParse ends with resetTokenState, so pctCount - and with it
				// ctTokenChar - was stale when p[0] was classified above. Restart
				// the outer loop so p[0] is re-classified under the state the
				// carrier's resolution left behind. The next iteration cannot
				// take this branch again because the carrier is now empty.
				continue
			}

			i := 1
			_ = p[pl-1] // bounds check hint
			for i < pl && ct[p[i]]&ctTokenChar == 0 {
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
		_ = p[pl-1] // bounds check hint
		for ; i < pl; i++ {
			switch cType := ct[p[i]]; {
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
				dotCount++
				colonRun = 0
			case cType == ctPct:
				// Percent character: the IPv6 zone delimiter.
				// Only one % is valid; tokens with pctCount >= 2 will be rejected
				// in tryParse. The count saturates at maxPctCount because nothing
				// distinguishes higher values, and an unsaturated uint8 would wrap
				// at 256 - reading 0 and making the scan treat a poisoned token as
				// non-zone text again, which is exactly what the overflow skip
				// relies on pctCount NOT doing.
				if pctCount < maxPctCount {
					pctCount++
				}
				colonRun = 0
			case pctCount == 0 && cType == ctColon:
				// Colon character: only counted when outside a zone (pctCount == 0).
				// Colons inside a zone portion fall through to the else/break below.
				// This means zone text like "eth0:1" is NOT supported; the colon in
				// zone portion acts as a delimiter and terminates the token.
				colonCount++
				colonRun++
				if colonRun > maxColonRun {
					maxColonRun = colonRun
				}
			default:
				goto scanDone
			}
		}
	scanDone:

		// Write accumulated counters back to the Streamer struct.
		s.dotCount = dotCount
		s.colonCount = colonCount
		s.pctCount = pctCount
		s.colonRun = colonRun
		s.maxColonRun = maxColonRun

		switch {

		// Total candidate bytes (carrier + new) exceed maxTokenLen.
		case len(s.carrier)+i > maxTokenLen:
			// Zone state live at the moment the run exceeded maxTokenLen.
			// Captured before resetTokenState clears pctCount, because the
			// overflow skip needs it to end the run where the main scan would.
			pctAtOverflow := pctCount

			// Emit carrier bytes first to preserve handler order.
			if len(s.carrier) > 0 {
				s.h.Handle(s.carrier, netip.Addr{})
				s.carrier = s.carrier[:0]
			}
			// Emit the oversized scanned bytes as non-IP.
			s.h.Handle(p[:i], netip.Addr{})
			s.resetTokenState()
			s.overflowPct = pctAtOverflow
			if i == pl {
				// The entire p chunk was consumed. If no delimiter was found,
				// subsequent bytes in the next Write belong to the same
				// oversized run -> enter overflow mode.
				s.overflowing = true
			}
			// If i < pl, a delimiter was found at position i.
			// State was reset, so the next loop iteration will process p[i:]
			// normally (the delimiter will be handled by the non-IP batching path).

		// A delimiter broke the scan loop (i < pl means p[i] is a delimiter).
		// The bytes in p[0:i] form a complete token.
		case i < pl:
			if len(s.carrier) == 0 {
				if i > 0 {
					s.tryParse(p[:i])
				}
			} else {
				s.carrier = append(s.carrier, p[:i]...)
				s.tryParse(s.carrier)
				s.carrier = s.carrier[:0]
			}
			// p[i] is a delimiter; it will be handled in the next loop iteration
			// by the non-IP batching path.

		// The entire p was consumed by the scan loop (i == pl).
		// No delimiter was found -> the token crosses a Write boundary.
		// Append scanned bytes to the carrier for the next Write call.
		default:
			s.carrier = append(s.carrier, p[:i]...)
		}

		p = p[i:]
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
		// held it back for the next call. Emit it now and let tryParse decide:
		// a complete address is reported as valid (input ending in "1.2.3.4"),
		// and anything else as a non-IP segment (input ending in "192.168").
		// Either way the emitted bytes are exactly the buffered bytes, so the
		// reconstruction invariant survives the flush.
		s.tryParse(s.carrier)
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

// tryParse reports raw to the Handler together with the address it parsed, or
// with a zero Addr when raw is not a valid IP.
//
// It expects the token counters on the Streamer (dotCount, colonCount, pctCount,
// colonRun, maxColonRun) to already describe raw, so it is only called for a
// token that Write or Flush has finished scanning. Each call emits exactly one
// segment and ends by resetting token state, so the caller may treat raw as
// consumed.
func (s *Streamer) tryParse(raw []byte) {
	var ok bool
	var addr netip.Addr
	rawLen := len(raw)
	ct := &charType

	switch {
	case s.colonCount == 0:
		// IPv4 requires:
		//   - exactly 3 dots (dotCount)
		//   - no '%' character (pctCount == 0)
		//   - length between minIPv4Len (7) and maxIPv4Len (15)
		//   - first and last bytes must be digits
		if s.pctCount == 0 && s.dotCount == 3 &&
			rawLen >= minIPv4Len && rawLen <= maxIPv4Len &&
			(ct[raw[0]]&ctDigit) != 0 && (ct[raw[rawLen-1]]&ctDigit) != 0 {
			addr, ok = parseIPv4Fast(raw)
			recordParseIPv4Fast(ok)
		}

	case s.pctCount == 0:
		// IPv6 (no zone) requires:
		//   - 2-7 colons (the full range of possible IPv6 colon counts,
		//     with a single "::" compression counting as at least 2)
		//   - maxConsecutiveColonRun <= 2 (only "::" is valid; ":::" is not)
		//   - either 0 dots (pure hex IPv6) or 3 dots (IPv4-mapped tail like ::ffff:1.2.3.4)
		//   - length between minIPv6Len (2) and maxIPv6Len (45)
		//   - first byte must be hex-digit or colon (not dot or %)
		//   - last byte must be hex-digit or colon (not dot or %)
		//   - without dots, all-single-colon tokens (maxColonRun==1) with !=7 colons
		//     are never valid IPv6 (e.g. time-format "00:00:00")
		if s.colonCount >= 2 && s.colonCount <= 7 && s.maxColonRun <= 2 &&
			(s.dotCount == 0 || s.dotCount == 3) &&
			rawLen >= minIPv6Len && rawLen <= maxIPv6Len &&
			(ct[raw[0]]&ctHexOrColon) != 0 && (ct[raw[rawLen-1]]&ctHexOrColon) != 0 &&
			(s.dotCount != 0 || s.maxColonRun != 1 || s.colonCount == 7) {
			var err error
			addr, err = netip.ParseAddr(unsafe.String(&raw[0], rawLen)) //nolint:gosec // raw is a caller-provided byte slice, length validated above
			ok = err == nil
			recordParseAddr(ok)
		}

	case s.pctCount == 1:
		// IPv6 with zone requires the same structural checks as plain IPv6:
		//   - 2-7 colons, maxColonRun <= 2
		//   - 0 or 3 dots
		//   - first byte must be hex-digit or colon
		//   - last byte must match ctIPv6ZoneChar, that is
		//     ct[raw[rawLen-1]]&ctIPv6ZoneChar != 0 (hex, non-hex-alpha, dot, or
		//     other zone char like _, -, ~)
		//   - without dots, all-single-colon tokens (maxColonRun==1) with !=7 colons
		//     are never valid IPv6 (e.g. time-format "00:00:00")
		if s.colonCount >= 2 && s.colonCount <= 7 && s.maxColonRun <= 2 &&
			(s.dotCount == 0 || s.dotCount == 3) &&
			rawLen >= minIPv6WithZoneLen && rawLen <= maxIPv6WithZoneLen &&
			(ct[raw[0]]&ctHexOrColon) != 0 && (ct[raw[rawLen-1]]&ctIPv6ZoneChar) != 0 &&
			(s.dotCount != 0 || s.maxColonRun != 1 || s.colonCount == 7) {

			// Locate the '%' separator. Search backward from rawLen-2 down to
			// minIPv6Len because zone length at least 1 byte.
			pctIdx := rawLen - 2
			for pctIdx >= minIPv6Len && raw[pctIdx] != '%' {
				pctIdx--
			}

			// Validate the '%' position:
			//   - It must be after the IPv6 address
			//   - Zone length must be at most maxIPv6ZoneLen
			//   - The byte before '%' must be a hex digit or colon (valid address end)
			//   - The byte after '%' must be a valid zone character
			if pctIdx >= minIPv6Len &&
				pctIdx >= rawLen-maxIPv6ZoneLen-1 &&
				(ct[raw[pctIdx-1]]&ctHexOrColon) != 0 &&
				(ct[raw[pctIdx+1]]&ctIPv6ZoneChar) != 0 {
				var err error
				addr, err = netip.ParseAddr(unsafe.String(&raw[0], rawLen)) //nolint:gosec // raw is a caller-provided byte slice, length validated above
				ok = err == nil
				recordParseAddr(ok)
			}
		}
	}

	s.h.Handle(raw, addr)
	s.resetTokenState()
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
func parseIPv4Fast(b []byte) (netip.Addr, bool) {
	n := len(b)

	if n < minIPv4Len || n > maxIPv4Len {
		return netip.Addr{}, false
	}

	var a [4]byte
	i := 0

	// octet 0
	{
		d := b[i] - '0'
		if d > 9 {
			return netip.Addr{}, false
		}
		v := int(d)
		i++

		if b[i] != '.' {
			d = b[i] - '0'
			if d > 9 || v == 0 {
				return netip.Addr{}, false
			}
			v = v*10 + int(d)
			i++

			if b[i] != '.' {
				d = b[i] - '0'
				if d > 9 {
					return netip.Addr{}, false
				}
				v = v*10 + int(d)
				if v > 255 {
					return netip.Addr{}, false
				}
				i++

				if b[i] != '.' {
					return netip.Addr{}, false
				}
			}
		}

		a[0] = byte(v) //nolint:gosec // v is range-checked to 0-255 above
		i++
	}

	// octet 1
	{
		d := b[i] - '0'
		if d > 9 {
			return netip.Addr{}, false
		}
		v := int(d)
		i++

		if b[i] != '.' {
			d = b[i] - '0'
			if d > 9 || v == 0 {
				return netip.Addr{}, false
			}
			v = v*10 + int(d)
			i++

			if b[i] != '.' {
				d = b[i] - '0'
				if d > 9 {
					return netip.Addr{}, false
				}
				v = v*10 + int(d)
				if v > 255 {
					return netip.Addr{}, false
				}
				i++

				if i >= n || b[i] != '.' {
					return netip.Addr{}, false
				}
			}
		}

		a[1] = byte(v) //nolint:gosec // v is range-checked to 0-255 above
		i++
	}

	// octet 2
	{
		if i >= n {
			return netip.Addr{}, false
		}
		d := b[i] - '0'
		if d > 9 {
			return netip.Addr{}, false
		}
		v := int(d)
		i++

		if i < n && b[i] != '.' {
			d = b[i] - '0'
			if d > 9 || v == 0 {
				return netip.Addr{}, false
			}
			v = v*10 + int(d)
			i++

			if i < n && b[i] != '.' {
				d = b[i] - '0'
				if d > 9 {
					return netip.Addr{}, false
				}
				v = v*10 + int(d)
				if v > 255 {
					return netip.Addr{}, false
				}
				i++

				if i >= n || b[i] != '.' {
					return netip.Addr{}, false
				}
			}
		}

		a[2] = byte(v) //nolint:gosec // v is range-checked to 0-255 above
		i++
	}

	// octet 3
	{
		if i >= n {
			return netip.Addr{}, false
		}
		d := b[i] - '0'
		if d > 9 {
			return netip.Addr{}, false
		}
		v := int(d)
		i++

		if i < n && b[i] != '.' {
			d = b[i] - '0'
			if d > 9 || v == 0 {
				return netip.Addr{}, false
			}
			v = v*10 + int(d)
			i++

			if i < n && b[i] != '.' {
				d = b[i] - '0'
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
		a[3] = byte(v) //nolint:gosec // v is range-checked to 0-255 above
	}

	return netip.AddrFrom4(a), true
}
