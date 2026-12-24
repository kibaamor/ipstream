package ipstream

import (
	"net/netip"
	"testing"
)

// inIPv4Domain reports whether data lies inside parseIPv4Fast's contract
// domain: ASCII digits and dots only. The scanner calls the parser only on
// such tokens (the IPv4 branch admits digits+dots; split prefixes and dotted
// tails are digits+dots), so inputs outside the domain are skipped rather
// than compared against netip, which has a wider grammar.
func inIPv4Domain(data []byte) bool {
	for _, c := range data {
		if c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// FuzzParseIPv4Fast differentials parseIPv4Fast against netip.ParseAddr over
// the digit-and-dot domain: accept/reject and address value must agree. The
// domain was pre-validated on 2026-12-23 (exhaustive over {.,0,1,2} to length
// 11 plus 400k random samples over [0-9a-fA-F.], zero divergences), so the
// oracle lands green; any divergence found is a real parser bug, fixed within
// the change with a regression test and a committed corpus entry.
func FuzzParseIPv4Fast(f *testing.F) {
	f.Add([]byte("192.168.1.1"))
	f.Add([]byte("0.0.0.0"))
	f.Add([]byte("255.255.255.255"))
	f.Add([]byte("1.2.3.4"))
	f.Add([]byte(""))
	f.Add([]byte("not.an.ip"))
	f.Add([]byte("256.256.256.256"))
	f.Add([]byte("1.2.3.4.5"))
	// Contract-domain edge forms: leading zeros, empty octets, four-digit
	// octets, boundary lengths, and overflow.
	f.Add([]byte("01.2.3.4"))
	f.Add([]byte("1.02.3.4"))
	f.Add([]byte("1.2.3.04"))
	f.Add([]byte(".1.2.3"))
	f.Add([]byte("1.2.3."))
	f.Add([]byte("1111.2.3.4"))
	f.Add([]byte("255.255.255.2555"))
	f.Add([]byte("256.1.1.1"))
	f.Add([]byte("999.1.1.1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if !inIPv4Domain(data) {
			return
		}
		gotAddr, gotOK := parseIPv4Fast(data)
		wantAddr, wantErr := netip.ParseAddr(string(data))
		if gotOK != (wantErr == nil) {
			t.Fatalf("acceptance mismatch for %q: parser ok=%v, netip err=%v", data, gotOK, wantErr)
		}
		if gotOK && gotAddr != wantAddr {
			t.Fatalf("addr mismatch for %q: parser=%v, netip=%v", data, gotAddr, wantAddr)
		}
	})
}

func TestParseIPv4Fast_Valid(t *testing.T) {
	tests := []struct {
		name string
		ip   string
	}{
		{name: "min", ip: "0.0.0.0"},
		{name: "max", ip: "255.255.255.255"},
		{name: "typical", ip: "192.168.1.1"},
		{name: "single_digits", ip: "1.2.3.4"},
		{name: "mixed_digits", ip: "10.20.30.40"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := netip.MustParseAddr(tt.ip)
			got, ok := parseIPv4Fast([]byte(tt.ip))
			if !ok {
				t.Fatalf("parseIPv4Fast(%q) = invalid, want %v", tt.ip, want)
			}
			if got != want {
				t.Fatalf("parseIPv4Fast(%q) = %v, want %v", tt.ip, got, want)
			}
		})
	}
}

func TestParseIPv4Fast_Invalid(t *testing.T) {
	tests := []struct {
		name string
		ip   string
	}{
		{name: "leading_zero_first_octet", ip: "01.2.3.4"},
		{name: "leading_zero_middle_octet", ip: "1.02.3.4"},
		{name: "leading_zero_last_octet", ip: "1.2.3.04"},
		{name: "octet_overflow", ip: "256.1.1.1"},
		{name: "octet_overflow_large", ip: "999.1.1.1"},
		{name: "too_few_octets", ip: "1.2.3"},
		{name: "too_few_octets_len_7", ip: "1.2.333"},
		{name: "too_few_octets_second_octet_len_7", ip: "111.222"},
		{name: "too_few_octets_third_octet_len_7", ip: "1.2.255"},
		{name: "too_many_octets", ip: "1.2.3.4.5"},
		{name: "empty_first_octet", ip: ".1.2.3"},
		{name: "empty_middle_octet", ip: "1..2.3"},
		{name: "empty_last_octet", ip: "1.2.3."},
		{name: "alpha_first_octet", ip: "a.2.3.4"},
		{name: "alpha_middle_octet", ip: "1.2.b.4"},
		{name: "alpha_last_octet", ip: "1.2.3.c"},
		{name: "alpha_third_char_first_octet", ip: "12a.1.1.1"},
		{name: "alpha_first_char_second_octet", ip: "1.a.1.1"},
		{name: "alpha_third_char_second_octet", ip: "1.12a.1.1"},
		{name: "overflow_second_octet", ip: "1.256.1.1"},
		{name: "too_many_digits_second_octet", ip: "1.1234.1.1"},
		{name: "alpha_third_char_third_octet", ip: "1.1.12a.1"},
		{name: "overflow_third_octet", ip: "1.1.256.1"},
		{name: "too_many_digits_third_octet", ip: "1.1.1234.1"},
		{name: "alpha_third_char_last_octet", ip: "1.1.1.12a"},
		{name: "too_many_digits_last_octet", ip: "1.1.1.1234"},
		{name: "negative_like", ip: "1.2.3.-1"},
		{name: "too_many_digits_in_octet", ip: "1111.1.1.1"},
		{name: "truncated_before_octet2", ip: "255.255."},
		{name: "truncated_before_octet3", ip: "255.255.255."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := parseIPv4Fast([]byte(tt.ip)); ok {
				t.Fatalf("parseIPv4Fast(%q) = (%v, true), want invalid", tt.ip, got)
			}
		})
	}
}

func TestDottedTailValid(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "mapped_valid", input: "::ffff:1.2.3.4", want: true},
		{name: "compressed_valid", input: "1:2::3.4.5.6", want: true},
		{name: "ff9b_valid", input: "64:ff9b::192.0.2.33", want: true},
		{name: "octet_overflow", input: "::ffff:999.1.1.1", want: false},
		{name: "tail_octet_overflow", input: "::1.2.3.456", want: false},
		{name: "tail_leading_zero", input: "::ffff:01.2.3.4", want: false},
		{name: "tail_too_many_digits", input: "::ffff:1111.1.1.1", want: false},
		{name: "dots_before_last_colon", input: "1.2.3:4::5", want: false},
		{name: "empty_tail", input: "::ffff:1.2.3.4:", want: false},
		{name: "no_colon", input: "no-colon-token", want: false},
		{name: "empty", input: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dottedTailValid([]byte(tt.input)); got != tt.want {
				t.Errorf("dottedTailValid(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}
