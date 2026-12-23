//go:build ipstreamstats

package ipstream

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestParseStats_ConcurrentStreamers(t *testing.T) {
	const (
		goroutines       = 8
		addressesPerFeed = 100
	)

	resetParseStats()

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			s := NewStreamer(HandleFunc(func([]byte, netip.Addr) {}))
			s.Write([]byte(strings.Repeat("1.2.3.4 ", addressesPerFeed)))
			s.Flush()
		}()
	}
	wg.Wait()

	stats := parseStatsSnapshot()
	want := uint64(goroutines * addressesPerFeed)
	if stats.IPv4FastCalls != want || stats.IPv4FastOK != want {
		t.Fatalf("IPv4 stats = calls %d ok %d, want %d/%d", stats.IPv4FastCalls, stats.IPv4FastOK, want, want)
	}
}

var overallBenchParseStats parseStats

func TestMain(m *testing.M) {
	code := m.Run()
	if overallBenchParseStats.IPv4FastCalls != 0 || overallBenchParseStats.IPv6FastCalls != 0 {
		fmt.Fprintf(os.Stderr,
			"parse stats overall: ipv4fast_calls=%d ipv4fast_ok=%d ipv4fast_ok%%=%.2f ipv6fast_calls=%d ipv6fast_ok=%d ipv6fast_ok%%=%.2f\n",
			overallBenchParseStats.IPv4FastCalls,
			overallBenchParseStats.IPv4FastOK,
			percent(overallBenchParseStats.IPv4FastOK, overallBenchParseStats.IPv4FastCalls),
			overallBenchParseStats.IPv6FastCalls,
			overallBenchParseStats.IPv6FastOK,
			percent(overallBenchParseStats.IPv6FastOK, overallBenchParseStats.IPv6FastCalls),
		)
	}
	os.Exit(code)
}

func resetBenchParseStats() {
	resetParseStats()
}

func reportBenchParseStats(b *testing.B, iterations int) {
	b.Helper()
	if iterations == 0 {
		return
	}

	stats := parseStatsSnapshot()
	overallBenchParseStats.IPv4FastCalls += stats.IPv4FastCalls
	overallBenchParseStats.IPv4FastOK += stats.IPv4FastOK
	overallBenchParseStats.IPv6FastCalls += stats.IPv6FastCalls
	overallBenchParseStats.IPv6FastOK += stats.IPv6FastOK

	b.ReportMetric(float64(stats.IPv4FastCalls)/float64(iterations), "ipv4fast_calls/op")
	b.ReportMetric(percent(stats.IPv4FastOK, stats.IPv4FastCalls), "ipv4fast_ok_%")
	b.ReportMetric(float64(stats.IPv6FastCalls)/float64(iterations), "ipv6fast_calls/op")
	b.ReportMetric(percent(stats.IPv6FastOK, stats.IPv6FastCalls), "ipv6fast_ok_%")
}

func percent(n, d uint64) float64 {
	if d == 0 {
		return 0
	}
	return 100 * float64(n) / float64(d)
}
