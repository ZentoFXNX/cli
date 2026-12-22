# Split-token authentication prototype

This repository contains a Go research prototype for the protocol described in
[`PLAN.md`](PLAN.md). It is not production-ready and does not replace a real
identity provider, CSRF review, deployment hardening, or independent
cryptographic review.

The prototype will use:

- ML-DSA-65-signed server-side PQT claims;
- a compact Ed25519-signed CT in an HttpOnly cookie;
- a PoP key bound inside the signed PQT;
- one-time DPoP-style proofs and refresh-token rotation backed by Valkey;
- fail-closed behavior when required state cannot be read or changed.

## Local development

The server requires the Go 1.27 toolchain and a running Valkey instance. The
default connection is `127.0.0.1:6379`; `VALKEY_URL` can be used for a remote
Valkey endpoint, including `rediss://` TLS URLs and credentials. Do not disable
TLS verification for remote deployments.

Generate local lab keys:

```sh
go run ./cmd/keygen
```

Copy the `export` lines printed by the command into a private shell session.
For a single-process local lab, start the API:

```sh
export VALKEY_ADDR=127.0.0.1:6379
export PUBLIC_BASE_URL=http://localhost:8080
go run ./cmd/server
```

In another terminal, copy `ISSUER_TOKEN` into that shell and run:

```sh
go run ./cmd/lab-client
```

The lab client exercises session issuance, resource access, proof replay
rejection, refresh rotation, logout, and post-logout rejection. It manually
resends cookies to exercise the API over local HTTP; this is not a browser
cookie-policy test. Use HTTPS for browser or remote testing.

`POST /sessions` is a lab issuer endpoint protected only by the static
`ISSUER_TOKEN`. It is not a user login implementation and must not be exposed
as an internet-facing identity provider. The client key is ephemeral and
intended only for experiments.

Run unit tests with:

```sh
go test ./...
```

Run the Valkey integration test against the configured local service with:

```sh
TEST_VALKEY=1 go test ./internal/store -run TestValkeySessionLifecycle -count=1
```

Run the end-to-end issuance/refresh/load/logout smoke tests against Valkey:

```sh
TEST_VALKEY=1 go test ./cmd/loadgen ./internal/service ./internal/store -count=1
```

The Go load generator exercises the full CT + Valkey + ML-DSA + DPoP path. Its
defaults match the proposed S1 profile; use shorter settings for a smoke run:

```sh
LOAD_RPS=20 LOAD_DURATION=10s LOAD_WORKERS=16 go run ./cmd/loadgen
```

It reports achieved throughput, response latency percentiles, generator queue
delay, HTTP status counts, and generator drops. It does not yet implement the
classic-JWT/no-DPoP comparison profiles or collect service/Valkey/VM CPU and
RAM; those need to be added before treating output as the complete S1
experiment. For comparable measurements, run every profile on the same VM
with unchanged vCPU and RAM limits. Prefer running the load generator outside
the test VM; if it shares the VM, record its resource use and account for its
impact.

## Experiment scope

The planned evaluation uses one Ubuntu VM for the IdP, resource service, and
Valkey. The services can run as separate processes on that VM, but no
inter-server network latency, network partition, or multi-verifier scaling
claims are part of the study. Keep the VM's vCPU/RAM allocation and software
configuration identical across algorithm profiles.

The classic-JWT/no-DPoP comparison profiles, automated CPU/RAM collection,
broader algorithm profiles, and browser validation remain follow-up
experiment work.

