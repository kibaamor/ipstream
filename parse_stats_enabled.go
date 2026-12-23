//go:build ipstreamstats

package ipstream

import "sync/atomic"

// parseStats reports parser call and success counters.
type parseStats struct {
	IPv4FastCalls uint64
	IPv4FastOK    uint64
	IPv6FastCalls uint64
	IPv6FastOK    uint64
}

var (
	parseIPv4FastCalls atomic.Uint64
	parseIPv4FastOK    atomic.Uint64
	parseIPv6FastCalls atomic.Uint64
	parseIPv6FastOK    atomic.Uint64
)

// resetParseStats clears parser counters.
func resetParseStats() {
	parseIPv4FastCalls.Store(0)
	parseIPv4FastOK.Store(0)
	parseIPv6FastCalls.Store(0)
	parseIPv6FastOK.Store(0)
}

// parseStatsSnapshot returns the current parser counters.
func parseStatsSnapshot() parseStats {
	return parseStats{
		IPv4FastCalls: parseIPv4FastCalls.Load(),
		IPv4FastOK:    parseIPv4FastOK.Load(),
		IPv6FastCalls: parseIPv6FastCalls.Load(),
		IPv6FastOK:    parseIPv6FastOK.Load(),
	}
}

func recordParseIPv4Fast(ok bool) {
	parseIPv4FastCalls.Add(1)
	if ok {
		parseIPv4FastOK.Add(1)
	}
}

func recordParseIPv6Fast(ok bool) {
	parseIPv6FastCalls.Add(1)
	if ok {
		parseIPv6FastOK.Add(1)
	}
}
