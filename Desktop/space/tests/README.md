# Synthetic account-issuance benchmarks

Run all three sequential benchmarks from the repository root:

```sh
bash tests/run-benchmarks.sh
```

By default, each benchmark runs for three seconds and repeats three times. To
change those values:

```sh
BENCH_DURATION=10s BENCH_COUNT=5 bash tests/run-benchmarks.sh
```

Every run creates a separate CSV file in `tests/results/`. Each row is one
benchmark repetition and includes the throughput and latency metrics, Go
version, OS/architecture, CPU model, logical core count, and RAM in bytes. The
script also prints the host details before running the benchmarks. The CSV is
ready to load with Python/pandas or matplotlib; no plotting code is included.

The benchmark processes one synthetic account at a time with `GOMAXPROCS=1`
and `-cpu 1`; it does not use a parallel benchmark loop. The measured operation
is token/session issuance, not account registration: the projects do not
implement an account database.

The Ed25519 case generates session and token IDs and signs one JWT. The
chunked post-quantum case does the same with ML-DSA-65 and also splits the
token into 3500-byte chunks. The combined case measures the service's complete
issue operation with Ed25519 + ML-DSA-65 and its in-memory state store. It does
not measure HTTP, network, or Valkey latency.

Output includes throughput (`accounts/s`), average time (`avg-ns/account`),
median observed latency (`p50-ns/account`), and the slowest observed
single-operation latency (`worst-ns/account`). The worst value is an observed
maximum for that run, not a theoretical upper bound. Compare results on the
same otherwise-idle machine; use repeated runs and report their variation.
