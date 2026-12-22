# Post-quantum JWT with cookie chunking

`ptokens` is a standalone Go research prototype for the third authentication
comparison profile: a complete compact JWT signed with ML-DSA-65 and carried
in multiple numbered HttpOnly cookies.

The resource endpoint rejoins the cookie chunks and verifies the JWT signature
and claims on every request. This profile is stateless: it does not use
Valkey, DPoP, proof replay state, refresh-token rotation, or server-side
revocation. The complete JWT is sent in every request, so the load report also
measures the cost of the larger Cookie header.

## Run

Generate a signing key and lab issuer token:

```sh
go run ./cmd/keygen
```

In a private shell, export the printed `PQT_MLDSA65_SEED` and `ISSUER_TOKEN`,
then start the server:

```sh
go run ./cmd/server
```

The API listens on `:8081` by default. `POST /sessions` issues the token and
sets cookies named `__Host-pq-jwt.0`, `__Host-pq-jwt.1`, etc. `GET /resource`
reassembles and verifies them. `GET /healthz` and `GET /keys` provide health
and public-key information.

Cookie values default to 3500 bytes per chunk. `COOKIE_CHUNK_BYTES` may be set
from 2048 through 3800. JWTs are limited to 16 KiB and eight chunks. Other
settings: `LISTEN_ADDR`, `TOKEN_TTL`, `TOKEN_ISSUER`, `TOKEN_AUDIENCE`, and
`PQ_KEY_ID`.

The cookies use the `Secure` attribute. The local load generator manually
resends their values over HTTP; it is not a browser cookie-policy test.

## Load test

Use the same load parameters as the other variants:

```sh
API_BASE_URL=http://localhost:8081 LOAD_RPS=500 LOAD_DURATION=5m \
LOAD_WORKERS=256 go run ./cmd/loadgen
```

Output includes target and achieved throughput, latency percentiles, HTTP
status counts, generator queue delay and drops, JWT size, number of cookie
chunks, and Cookie-header size. This is a full-profile comparison, not a pure
signature microbenchmark: unlike the split-token design, this profile sends
the whole PQ JWT on every request; unlike the ordinary Ed25519 JWT baseline,
its signature is ML-DSA-65.

## Tests

```sh
go test ./...
```

This lab issuer is protected only by a static `ISSUER_TOKEN`; do not expose it
as an internet-facing identity provider. The prototype is not production
ready and does not provide session revocation or replay protection.
