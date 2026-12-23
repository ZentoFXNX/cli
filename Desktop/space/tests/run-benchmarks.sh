#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DURATION="${BENCH_DURATION:-3s}"
COUNT="${BENCH_COUNT:-3}"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
RESULTS_DIR="$ROOT/tests/results"
RESULTS_FILE="$RESULTS_DIR/benchmark-$RUN_ID.csv"
OUTPUT_FILE="$(mktemp)"

cleanup() {
	rm -f "$OUTPUT_FILE"
}
trap cleanup EXIT

system="$(uname -s)"
goos="$(go env GOOS)"
goarch="$(go env GOARCH)"
go_version="$(go version)"
case "$system" in
Darwin)
	logical_cores="$(sysctl -n hw.logicalcpu)"
	ram_bytes="$(sysctl -n hw.memsize)"
	cpu_model="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || true)"
	if [[ -z "$cpu_model" ]]; then
		cpu_model="$(sysctl -n hw.model)"
	fi
	;;
Linux)
	logical_cores="$(nproc --all 2>/dev/null || getconf _NPROCESSORS_ONLN)"
	ram_kib="$(awk '/^MemTotal:/ { print $2; exit }' /proc/meminfo)"
	ram_bytes="$((ram_kib * 1024))"
	cpu_model="$(awk -F: '
		/model name/ { model = $2 }
		/^Hardware/ { hardware = $2 }
		END {
			if (model != "") {
				print model
			} else {
				print hardware
			}
		}
	' /proc/cpuinfo | sed 's/^[[:space:]]*//')"
	;;
*)
	logical_cores="$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 'unknown')"
	ram_bytes="unknown"
	cpu_model="unknown"
	;;
esac
if [[ -z "$cpu_model" ]]; then
	cpu_model="unknown"
fi

ram_display="$(
	awk -v bytes="$ram_bytes" 'BEGIN {
		if (bytes ~ /^[0-9]+$/) {
			printf "%.2f GiB", bytes / 1073741824
		} else {
			print bytes
		}
	}'
)"

csv_escape() {
	local value="$1"
	value="${value//\"/\"\"}"
	printf '"%s"' "$value"
}

mkdir -p "$RESULTS_DIR"
printf 'timestamp,project,goos,goarch,cpu_model,logical_cores,ram_bytes,go_version,go_maxprocs,benchmark,iterations,ns_per_op,accounts_per_second,avg_ns_per_account,p50_ns_per_account,worst_ns_per_account,bytes_per_op,allocs_per_op\n' > "$RESULTS_FILE"

printf 'Benchmark host: %s/%s, CPU: %s, logical cores: %s, RAM: %s\n' \
	"$goos" "$goarch" "$cpu_model" "$logical_cores" "$ram_display"
printf 'Go: %s; GOMAXPROCS=1; benchmark operations are sequential.\n' "$go_version"

run_benchmark() {
	local project="$1"
	local package="$2"
	local metadata
	printf '\n=== %s ===\n' "$project"
	metadata="$(
		printf '%s,%s,%s,%s,%s,%s,%s,%s,1' \
			"$(csv_escape "$(date -u +%Y-%m-%dT%H:%M:%SZ)")" \
			"$(csv_escape "$project")" \
			"$(csv_escape "$goos")" \
			"$(csv_escape "$goarch")" \
			"$(csv_escape "$cpu_model")" \
			"$logical_cores" \
			"$ram_bytes" \
			"$(csv_escape "$go_version")"
	)"
	if ! (
		cd "$ROOT/$project"
		GOMAXPROCS=1 go test \
			-run '^$' \
			-bench '^BenchmarkAccountIssue$' \
			-benchmem \
			-benchtime "$DURATION" \
			-cpu 1 \
			-count "$COUNT" \
			"$package"
	) 2>&1 | tee "$OUTPUT_FILE"; then
		return 1
	fi
	if ! awk -v metadata="$metadata" '
		$1 ~ /^BenchmarkAccountIssue(-[0-9]+)?$/ {
			iterations = $2
			for (i = 3; i <= NF; i++) {
				if ($i == "ns/op") ns_op = $(i-1)
				if ($i == "accounts/s") accounts_per_second = $(i-1)
				if ($i == "avg-ns/account") average = $(i-1)
				if ($i == "p50-ns/account") median = $(i-1)
				if ($i == "worst-ns/account") worst = $(i-1)
				if ($i == "B/op") bytes_per_op = $(i-1)
				if ($i == "allocs/op") allocs_per_op = $(i-1)
			}
			if (ns_op == "" || accounts_per_second == "" || average == "" ||
				median == "" || worst == "" || bytes_per_op == "" || allocs_per_op == "") {
				exit 1
			}
			printf "%s,BenchmarkAccountIssue,%s,%s,%s,%s,%s,%s,%s,%s\n", metadata, iterations, ns_op, accounts_per_second, average, median, worst, bytes_per_op, allocs_per_op
			records++
			ns_op = accounts_per_second = average = median = worst = bytes_per_op = allocs_per_op = ""
		}
		END {
			if (records == 0) exit 1
		}
	' "$OUTPUT_FILE" >> "$RESULTS_FILE"; then
		printf 'Could not parse benchmark metrics for %s.\n' "$project" >&2
		return 1
	fi
}

run_benchmark normaltokens ./internal/protocol
run_benchmark ptokens ./internal/chunkedjwt
run_benchmark mergetokens ./internal/service

printf '\nCSV results saved to: %s\n' "$RESULTS_FILE"
