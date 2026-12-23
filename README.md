# ipstream

[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fkibaamor%2Fipstream.svg?type=shield)](https://app.fossa.com/projects/git%2Bgithub.com%2Fkibaamor%2Fipstream?ref=badge_shield)
[![Codecov](https://codecov.io/gh/kibaamor/ipstream/branch/main/graph/badge.svg?token=tNKcOjlxLo)](https://codecov.io/gh/kibaamor/ipstream)
[![Go Reference](https://pkg.go.dev/badge/github.com/kibaamor/ipstream.svg)](https://pkg.go.dev/github.com/kibaamor/ipstream)

`ipstream` is a dependency-free Go library and CLI that extracts IPv4 and IPv6 addresses from byte streams.

## Behavior

`ipstream` extracts IP addresses embedded in arbitrary byte streams — log lines, `key=value` pairs, JSON, or anything else. Recognition rules:

- IPv4 and IPv6 are both recognized, including IPv6 zone IDs (`fe80::1%eth0`) and IPv4-mapped IPv6 (`::ffff:1.2.3.4`).
- A colon after an IPv4 address starts a port suffix, not part of the address: `127.0.0.1:1234` extracts `127.0.0.1`. Brackets are not address characters, so `[::1]:80` extracts `::1`.
- Ambiguous tokens resolve as addresses: `::1:80` is a single valid IPv6 address, not `::1` followed by a port.
- Malformed candidates are never extracted: time-like tokens (`00:00:00`), out-of-range or leading-zero octets (`999.1.1.1`, `010.1.1.1`), and tokens with too many dots or colons (`1.2.3.4.5`).
- Results do not depend on how the input is chunked: `Write` boundaries never change what is extracted.
- The CLI prints each address exactly as it appears in the input. The library additionally exposes the canonical form: for `0:0:0:0:0:0:0:1`, `raw` preserves those bytes while `addr` prints as `::1`.

## CLI

The `ipstream` command extracts IPv4 and IPv6 addresses from standard input, one per line. It exits 0 on success, 1 on an input or output error, and 2 on a usage error.

### Install

#### Download prebuilt binaries

Download an archive from [GitHub Releases](https://github.com/kibaamor/ipstream/releases/latest).

Optionally, download `checksums.txt` and verify the archive:

```bash
cd path/to/downloads
sha256sum -c checksums.txt --ignore-missing
```

> On macOS, use `shasum -a 256 -c checksums.txt --ignore-missing` instead.

Extract the archive and place `ipstream` in your `PATH`.

#### Container image

```bash
docker run --rm -i ghcr.io/kibaamor/ipstream:latest < input.log
```

#### Install from source

```bash
go install github.com/kibaamor/ipstream/cmd/ipstream@latest
```

### Usage

```bash
ipstream < input.log
```

Useful flags: `-h/--help`, `-v/--version`.

## Go Library

The Go library scans arbitrary chunks and reports both IP and non-IP segments to a handler.

### Install

Requires Go 1.23 or later.

```bash
go get github.com/kibaamor/ipstream
```

### Usage

Use `NewStreamer` to scan arbitrary chunks. The handler receives every input segment; `addr.IsValid()` means `raw` parsed as `addr`, and `raw` is only valid during the call, so copy it if you keep it.
Call `Flush` when the current input boundary should emit a pending token; the same streamer can continue accepting `Write` calls afterward.

```go
package main

import (
	"fmt"
	"net/netip"

	"github.com/kibaamor/ipstream"
)

func main() {
	streamer := ipstream.NewStreamer(ipstream.HandleFunc(func(raw []byte, addr netip.Addr) {
		if addr.IsValid() {
			fmt.Println(addr)
		}
	}))

	streamer.Write([]byte("client=192.168.1.1 "))
	streamer.Write([]byte("gateway=2001:db8::1"))
	streamer.Flush() // emits the pending token; more writes are still allowed
	streamer.Write([]byte(" next-hop=10.0.0.1 "))
	streamer.Write([]byte(" next-hop=127.0.0.1:1234 "))
}
```

Output:

```text
192.168.1.1
2001:db8::1
10.0.0.1
127.0.0.1
```

## Development

Common tasks are defined in the [Makefile](./Makefile), run `make` for the full list.

| Target                     | Description                                                |
| -------------------------- | ---------------------------------------------------------- |
| `make build`               | Build the CLI into`./ipstream` with version metadata       |
| `make test`                | Run tests (default build)                                  |
| `make test-ci`             | Run the CI test gate: race +`ipstreamstats` tag + coverage |
| `make check`               | Run vet, lint, build, test, and fuzz in sequence           |
| `make fuzz`                | Fuzz each`FUZZ_TARGETS` target (`FUZZ_TIME` each)          |
| `make fuzz-all`            | `fuzz`, then `fuzz-ipv6` (the long-campaign target)        |
| `make fuzz-ipv6`           | Differential-fuzz`parseIPv6Fast` against `netip.ParseAddr` |
| `make bench`               | Run all benchmarks (`BENCH_TIME` each)                     |
| `make bench-parse-stats`   | Run parse-stats benchmarks (`ipstreamstats` tag)           |
| `make coverage`            | Coverage reports under`.coverage/` (`ipstreamstats` tag)   |
| `make profile-cpu`         | Benchmarks + CPU profile into`.profiles/<run>/`            |
| `make profile-cpu-reports` | `profile-cpu` + pprof reports + benchstat comparison       |
| `make lint`                | golangci-lint on both build variants                       |
| `make lint-fix`            | `lint` with `--fix` applied                                |
| `make vet`                 | `go vet` on both build variants                            |
| `make bce`                 | Diagnostic BCE scan (never fails)                          |
| `make clean`               | Clear test cache and built artifacts (`.profiles` kept)    |

## Issues

Bug reports and feature suggestions are welcome in [GitHub Issues](https://github.com/kibaamor/ipstream/issues).

When reporting a bug, please include the input that reproduces it, the expected output, the actual output, and the `ipstream -v` version information if you are using the CLI.

## License

Apache License 2.0. See [LICENSE](./LICENSE).
