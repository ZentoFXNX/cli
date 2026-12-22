# Token comparison frontend

This local-only page lets you choose one of the three token prototypes, issue a
test session, and call its protected `/resource` endpoint. If both steps
succeed, it navigates to an intentionally blank page. Use the browser Back
button to return and choose another format.

See [jwt-basics.mmd](./jwt-basics.mmd) for the basic JWT login flow and
[token-flow.mmd](./token-flow.mmd) for a comparison of the three prototypes.

The UI does not persist issuer tokens in browser storage. When using the
launcher below, it pre-fills the token for each profile; with manually started
APIs, enter the matching `ISSUER_TOKEN` yourself. For split-token, the browser
generates an ephemeral Ed25519 PoP key and signs a one-use DPoP proof in memory.

## One-command local run

From fish, run:

```fish
cd /Users/nikko/Desktop/space/web
fish start.fish
```

Or, from the `web` directory:

```sh
go run ./cmd/launch
```

The launcher creates fresh temporary keys, builds and starts all three APIs,
starts a local Valkey if one is not already listening on port 6379, and starts
the frontend. It does not print or save the generated keys. The issuer tokens
are passed to the loopback-only UI and filled into the password field for each
profile. Stop the launcher with Ctrl+C; only processes it started are stopped.
If an API/UI port (8080, 8081, 8082, or 8090) is already occupied, stop that
service and retry.

The launcher terminal logs each proxied API request with token format, method,
endpoint, outcome (`issued`, `accepted`, `rejected`, etc.), HTTP status, and
duration. It never logs JWT values, cookies, issuer tokens, subjects, or claims.

The UI config endpoint includes the temporary issuer tokens, so keep this
development UI local and do not expose it to the internet.

## Start the APIs

Start Valkey, then start the split-token API from `../mergetokens` using its
normal key setup. It defaults to port 8080 and should use:

```sh
PUBLIC_BASE_URL=http://localhost:8080
```

Start the ordinary Ed25519 JWT API from `../normaltokens` on port 8082:

```sh
LISTEN_ADDR=:8082
```

Start the chunked ML-DSA-65 JWT API from `../ptokens` on port 8081:

```sh
LISTEN_ADDR=:8081
```

Generate and configure keys and issuer tokens as described in each project's
README. The three issuer tokens may differ; enter the one belonging to the
currently selected profile.

## Start the UI

```sh
cd web
go run .
```

Open <http://127.0.0.1:8090>. The UI server reverse-proxies requests to the
three API origins, keeping the browser on one origin so HttpOnly cookies work
without adding CORS configuration to the prototype APIs.

Default API origins:

| Profile | URL |
|---|---|
| Split-token | `http://localhost:8080` |
| Ed25519 JWT | `http://localhost:8082` |
| Chunked ML-DSA JWT | `http://localhost:8081` |

Override them with `SPLIT_API_URL`, `ED_API_URL`, and `PQ_API_URL`. Set
`SPLIT_PUBLIC_BASE_URL` to the exact origin configured as `PUBLIC_BASE_URL` in
the split-token API; the browser uses it as the DPoP `htu` value. Set
`WEB_ADDR` to change the UI listen address.

The prototype issuer endpoints use static bearer tokens and are not real user
login systems. Keep all services local; do not expose this UI or its APIs to
the internet.
