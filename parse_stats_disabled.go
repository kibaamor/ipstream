//go:build !ipstreamstats

package ipstream

// These are the no-op twins of the counters in parse_stats_enabled.go. They
// exist so the default build, which never reads the stats, compiles the record
// calls away entirely instead of paying for atomics in the scan loop. Their
// signatures have to stay in sync with the ipstreamstats build.

func recordParseIPv4Fast(_ bool) {}

func recordParseIPv6Fast(_ bool) {}
