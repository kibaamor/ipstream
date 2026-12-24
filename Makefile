.DEFAULT_GOAL := help
.PHONY: help build test test-ci vet bench bench-parse-stats fuzz fuzz-all fuzz-ipv6 bce coverage profile-cpu profile-cpu-reports clean lint lint-fix check

VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -X main.version=$(VERSION) -X main.gitCommit=$(GIT_COMMIT) -X main.buildDate=$(BUILD_DATE)
STATS_BUILD_FLAGS ?= -tags='ipstreamstats'
BENCH_TIME ?= 3s
PARSE_STATS_BENCH ?= ^BenchmarkWrite_
FUZZ_TIME ?= 10s
# Quick-regression fuzz targets, fuzzed one per go test invocation
# (-fuzz matches exactly one target). Add new quick targets here.
FUZZ_TARGETS ?= FuzzParseIPv4Fast FuzzChunkInvariantIPs FuzzStreamerWrite FuzzStreamerDifferential
BCE_FILTER ?= ^\./streamer.*\.go:
COVERAGE_OUT_DIR ?= .coverage
COVERAGE_PROFILE ?= $(COVERAGE_OUT_DIR)/coverage.out
COVERAGE_FUNC ?= $(COVERAGE_OUT_DIR)/coverage.txt
COVERAGE_HTML ?= $(COVERAGE_OUT_DIR)/coverage.html

IPSTREAM_BIN := ipstream
PROFILE_PKG ?= .
PROFILE_BENCH ?= .
PROFILE_RUN_ID := $(shell date +"%Y%m%d_%H%M%S")
PROFILE_OUT_BASE_DIR ?= .profiles
PROFILE_OUT_DIR ?= $(PROFILE_OUT_BASE_DIR)/$(PROFILE_RUN_ID)
PROFILE_OUT_PREFIX ?= $(PROFILE_OUT_DIR)/ipstream_cpu
PROFILE_PPROF := $(PROFILE_OUT_PREFIX).pprof
PROFILE_TOP := $(PROFILE_OUT_PREFIX)_top.txt
PROFILE_LINES := $(PROFILE_OUT_PREFIX)_lines.txt
PROFILE_DOT := $(PROFILE_OUT_PREFIX).dot
PROFILE_SVG := $(PROFILE_OUT_PREFIX).svg
PROFILE_BENCH_OUTPUT := $(PROFILE_OUT_PREFIX)_bench.txt
PROFILE_BENCH_NAME ?= $(notdir $(PROFILE_BENCH_OUTPUT))
PROFILE_BENCHSTAT := $(PROFILE_OUT_PREFIX)_benchstat.txt
PROFILE_ALL_FUNCS_LINES := $(PROFILE_OUT_PREFIX)_allfuncs_list.txt
PROFILE_LIST_REGEX ?= github.com/kibaamor/ipstream\..*

help:
	@echo "ipstream make targets:"
	@echo ""
	@echo "  build                Build the CLI into ./ipstream with version metadata"
	@echo "  test                 Run tests (default build)"
	@echo "  test-ci              Run the CI test gate: race + ipstreamstats tag + coverage"
	@echo "  check                Run vet, lint, build, test, and fuzz in sequence"
	@echo "  fuzz                 Fuzz quick targets (FUZZ_TIME each). Oracle classes:"
	@echo "                         FuzzParseIPv4Fast/IPv6Fast: netip differential;"
	@echo "                         FuzzChunkInvariantIPs: chunk-invariance + reconstruction;"
	@echo "                         FuzzStreamerWrite: crash + reconstruction smoke;"
	@echo "                         FuzzStreamerDifferential: segment-level netip differential."
	@echo "  fuzz-all             fuzz, then fuzz-ipv6 (the long-campaign target)"
	@echo "  fuzz-ipv6            Differential-fuzz parseIPv6Fast against netip.ParseAddr"
	@echo "                         (release gate: long FUZZ_TIME per the target's protocol)"
	@echo "  bench                Run all benchmarks (BENCH_TIME each)"
	@echo "  bench-parse-stats    Run parse-stats benchmarks (ipstreamstats tag)"
	@echo "  coverage             Coverage reports under .coverage/ (ipstreamstats tag)"
	@echo "  profile-cpu          Benchmarks + CPU profile into .profiles/<run>/"
	@echo "  profile-cpu-reports  profile-cpu + pprof reports + benchstat comparison"
	@echo "  lint                 golangci-lint on both build variants"
	@echo "  lint-fix             lint with --fix applied"
	@echo "  vet                  go vet on both build variants"
	@echo "  bce                  Diagnostic BCE scan (never fails; see its comment)"
	@echo "  clean                Clear test cache and built artifacts (.profiles kept)"
	@echo ""
	@echo "Key variables: FUZZ_TIME, FUZZ_TARGETS, BENCH_TIME, STATS_BUILD_FLAGS"

# Run each gate as its own sub-make: recipe lines of one target stay serial
# even under `make -j`, unlike prerequisite lists.
check:
	$(MAKE) vet
	$(MAKE) lint
	$(MAKE) build
	$(MAKE) test
	$(MAKE) fuzz
	@echo "All checks passed."

# .profiles/ is intentionally preserved: those directories are the benchstat
# comparison history used by profile-cpu-reports.
clean:
	go clean -testcache
	rm -f $(IPSTREAM_BIN)
	rm -rf $(COVERAGE_OUT_DIR)

# Run both build variants: files behind //go:build ipstreamstats are invisible
# to a default-tagged vet run.
vet:
	go vet ./...
	go vet $(STATS_BUILD_FLAGS) ./...

# Two-pass lint: a default run cannot see build-tagged files; a single
# --build-tags run would in turn miss !ipstreamstats files.
lint:
	golangci-lint run ./...
	golangci-lint run --build-tags=ipstreamstats ./...

# Two-pass, mirroring lint.
lint-fix:
	golangci-lint run --fix ./...
	golangci-lint run --fix --build-tags=ipstreamstats ./...

# The single main-package build transitively compiles the library package;
# no separate `go build ./...` pass is needed.
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(IPSTREAM_BIN) ./cmd/ipstream

test:
	go test -count=1 ./...

# CI's test gate; ci.yml and release.yml invoke this target. -count=1
# replaces CI's former `go clean -testcache` prefix (same freshness, no
# global side effect). Only the ipstreamstats variant runs here: the default
# variant contributes no test functions of its own, and dual-variant `vet`
# guards the disabled twins' signature sync in CI.
test-ci:
	go test -count=1 -race $(STATS_BUILD_FLAGS) -covermode=atomic -coverprofile=coverage.txt ./...

bench:
	go test -run '^$$' -bench . -benchmem -benchtime=$(BENCH_TIME) ./...

bench-parse-stats:
	go test $(STATS_BUILD_FLAGS) -run '^$$' -bench '$(PARSE_STATS_BENCH)' -benchmem -benchtime=$(BENCH_TIME) .

# One go test invocation per target: -fuzz matches exactly one target.
# Targets are validated against `go test -list` first: an unknown name would
# otherwise fuzz nothing and still pass (go test only warns). A counterexample
# fails the make (|| exit 1).
fuzz:
	@available=$$(go test -list '^Fuzz' . 2>/dev/null | grep '^Fuzz'); \
	for t in $(FUZZ_TARGETS); do \
		echo "$$available" | grep -qx -- "$$t" || { echo "error: fuzz target '$$t' not found in package" >&2; exit 1; }; \
	done; \
	for t in $(FUZZ_TARGETS); do \
		echo "==> fuzzing $$t ($(FUZZ_TIME))"; \
		go test -run='^$$' -fuzz=$$t -fuzztime=$(FUZZ_TIME) . || exit 1; \
	done

# Aggregate: quick regression targets, then the IPv6 campaign target.
fuzz-all:
	$(MAKE) fuzz
	$(MAKE) fuzz-ipv6

# Differential fuzz of parseIPv6Fast against netip.ParseAddr. Release-gate
# campaigns use a long FUZZ_TIME (hours); see the target's doc comment in
# ipv6_parse_internal_test.go for the protocol.
fuzz-ipv6:
	go test -run='^$$' -fuzz=FuzzParseIPv6Fast -fuzztime=$(FUZZ_TIME) .

# Diagnostic scan, not a gate: always exits 0. check_bce is compile-time
# analysis, so -run='^$' skips test execution. Compiler stderr is grepped for
# BCE findings; test results and compile errors in files outside BCE_FILTER
# are intentionally not shown. BCE_FILTER encodes the pre-rename file layout
# (still matches streamer.go, streamer_chartype.go, and the streamer test
# files; renamed ipv4_parse_* test files no longer match).
bce:
	go test -run='^$$' -gcflags='all=-d=ssa/check_bce/debug=1' ./... 2>&1 >/dev/null | grep -E '$(BCE_FILTER)' || true

coverage:
	mkdir -p $(COVERAGE_OUT_DIR)
	go test $(STATS_BUILD_FLAGS) -count=1 -covermode=atomic -coverprofile $(COVERAGE_PROFILE) ./...
	go tool cover -func $(COVERAGE_PROFILE) | tee $(COVERAGE_FUNC)
	go tool cover -html $(COVERAGE_PROFILE) -o $(COVERAGE_HTML)
	@echo "Generated:"
	@echo "  $(COVERAGE_PROFILE)"
	@echo "  $(COVERAGE_FUNC)"
	@echo "  $(COVERAGE_HTML)"

profile-cpu:
	mkdir -p $(PROFILE_OUT_DIR)
	bash -o pipefail -c "go test -run '^$$' -bench '$(PROFILE_BENCH)' -benchmem -benchtime=$(BENCH_TIME) -cpuprofile $(PROFILE_PPROF) $(PROFILE_PKG) | tee $(PROFILE_BENCH_OUTPUT)"

profile-cpu-reports: profile-cpu
	go tool pprof -top $(PROFILE_PPROF) > $(PROFILE_TOP)
	go tool pprof -lines -text $(PROFILE_PPROF) > $(PROFILE_LINES)
	go tool pprof -dot $(PROFILE_PPROF) > $(PROFILE_DOT)
	@if command -v dot >/dev/null 2>&1; then \
		dot -Tsvg $(PROFILE_DOT) -o $(PROFILE_SVG); \
	else \
		echo "graphviz dot not found; skipping SVG report"; \
	fi
	go tool pprof -list '$(PROFILE_LIST_REGEX)' $(PROFILE_PPROF) > $(PROFILE_ALL_FUNCS_LINES)
	@prev=$$(find $(PROFILE_OUT_BASE_DIR) -mindepth 1 -maxdepth 1 -type d ! -path '$(PROFILE_OUT_DIR)' | sort | tail -n 1); \
	if [ -n "$$prev" ] && [ -f "$$prev/$(PROFILE_BENCH_NAME)" ]; then \
		if command -v benchstat >/dev/null 2>&1; then \
			benchstat "$$prev/$(PROFILE_BENCH_NAME)" "$(PROFILE_BENCH_OUTPUT)" | tee "$(PROFILE_BENCHSTAT)"; \
		else \
			echo "benchstat not found; skipping benchmark comparison"; \
		fi; \
	else \
		echo "No previous profile benchmark output found; skipping benchmark comparison"; \
	fi
	@echo "Generated:"
	@echo "  $(PROFILE_PPROF)"
	@echo "  $(PROFILE_BENCH_OUTPUT)"
	@echo "  $(PROFILE_TOP)"
	@echo "  $(PROFILE_LINES)"
	@echo "  $(PROFILE_DOT)"
	@if [ -f "$(PROFILE_SVG)" ]; then echo "  $(PROFILE_SVG)"; fi
	@echo "  $(PROFILE_ALL_FUNCS_LINES)"
	@if [ -f "$(PROFILE_BENCHSTAT)" ]; then echo "  $(PROFILE_BENCHSTAT)"; fi
