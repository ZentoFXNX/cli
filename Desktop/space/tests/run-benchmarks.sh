#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DURATION="${BENCH_DURATION:-3s}"
COUNT="${BENCH_COUNT:-3}"

run_benchmark() {
	local project="$1"
	local package="$2"
	printf '\n=== %s ===\n' "$project"
	(
		cd "$ROOT/$project"
		GOMAXPROCS=1 go test \
			-run '^$' \
			-bench '^BenchmarkAccountIssue$' \
			-benchmem \
			-benchtime "$DURATION" \
			-cpu 1 \
			-count "$COUNT" \
			"$package"
	)
}

run_benchmark normaltokens ./internal/protocol
run_benchmark ptokens ./internal/chunkedjwt
run_benchmark mergetokens ./internal/service
