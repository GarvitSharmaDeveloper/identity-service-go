# identity-service-go

A small identity service in Go that plays the two roles an application has
towards an enterprise identity provider:

1. **OpenID Connect relying party and resource server.** Signs users in with
   the authorization code flow and PKCE, validates ID tokens, keeps server-side
   sessions, and protects an API with bearer JWTs and scopes.
2. **SCIM 2.0 server.** Lets the identity provider create, update, deactivate
   and delete users and groups (RFC 7643 / RFC 7644), backed by PostgreSQL.

I have spent a few years on the identity provider side of these protocols
(PingFederate, PingOne). I wrote this to implement the other side from the
specifications, with the standard library where possible, and to learn Go on a
problem I already understand. The targets are Microsoft Entra ID and Okta; a
mock provider in the repository stands in for them in tests and benchmarks.

## Architecture

```mermaid
flowchart LR
    browser([Browser])
    client([API client])
    idp["Identity provider<br/>Entra ID, Okta or cmd/mockidp"]

    subgraph svc ["identityd"]
        direction TB
        mw["middleware<br/>recover, request ID, access log, security headers"]
        auth["web: login, callback, logout<br/>session cookie"]
        api["web: /api/v1<br/>requireBearer + scopes"]
        scim["scim: /scim/v2<br/>Users, Groups, PATCH, filter, ETag"]
        oidc["oidc: discovery, PKCE,<br/>JWKS cache, verifier"]
        sess[("sessions<br/>in memory")]
        store{{"scim.Store"}}
        mw --> auth & api & scim
        auth --> oidc
        api --> oidc
        auth --> sess
        api --> store
        scim --> store
    end

    pg[(PostgreSQL)]
    mem[("memory store<br/>tests")]

    browser -- "GET /auth/login, /auth/callback" --> mw
    client -- "Authorization: Bearer JWT" --> mw
    idp -- "SCIM provisioning, bearer token" --> mw
    oidc -- "discovery, JWKS, token endpoint" --> idp
    browser -. "redirect to /authorize" .-> idp
    store --> pg
    store -.-> mem
```

Sign-in, for reference when reading `internal/web/auth.go`:

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as identityd
    participant P as Identity provider
    B->>S: GET /auth/login
    Note over S: new state, nonce, PKCE verifier<br/>stored server-side, keyed by state<br/>ids_login cookie binds state to this browser
    S-->>B: 302 to /authorize with state, nonce, code_challenge (S256)
    B->>P: sign in
    P-->>B: 302 to /auth/callback with code and state
    B->>S: GET /auth/callback
    Note over S: state must match the cookie<br/>login state is taken (single use)
    S->>P: POST /token (code, code_verifier, client auth)
    P-->>S: id_token
    S->>P: GET jwks_uri (only when the kid is not cached)
    Note over S: verify signature, iss, aud, exp, nonce<br/>new session ID
    S-->>B: 303 return path, Set-Cookie ids_session
```

Layout:

```
cmd/identityd     the service
cmd/mockidp       the mock OpenID Connect provider as a standalone server
cmd/loadgen       the load generator behind "make bench"
internal/oidc     discovery, PKCE, JWKS cache, token verifier, code exchange
internal/session  session and login-state stores
internal/scim     resources, filter parser, PATCH, handlers, memory and PostgreSQL stores
internal/web      routes, middleware, login flow, API
internal/mockidp  the mock provider (also used in-process by the tests)
internal/config   configuration from the environment
docs/             setup steps for Entra ID and Okta
bench/            benchmark script and the committed results
```

## What it does

OpenID Connect and the API:

- Discovery from `<issuer>/.well-known/openid-configuration`, with the issuer
  in the document required to equal the configured one.
- Authorization code flow with PKCE (S256), `state` bound to the browser, a
  `nonce` per login, and single-use login state so a callback cannot be
  replayed.
- ID token validation: RS256 signature against the provider's JWKS, `iss`,
  `aud` (and `azp` when there are several audiences), `exp`, `nbf`, `nonce`.
- JWKS cache that refetches on an unknown `kid`, so key rotation needs no
  restart, with a rate limit on refetches and stale-on-error.
- Server-side sessions behind an opaque, HttpOnly, SameSite=Lax cookie. The
  session ID is new on every login.
- `GET /api/v1/whoami` and `GET /api/v1/directory/users[/{id}]` behind bearer
  middleware: 401 with `WWW-Authenticate` for a bad token, 403
  `insufficient_scope` for a missing scope (RFC 6750). Scopes are read from
  `scope`, `scp` (string or array) and `roles`.
- Logout that removes the session and redirects to the provider's
  `end_session_endpoint` with `id_token_hint`.

SCIM 2.0 under `/scim/v2`:

- `Users` and `Groups`: POST, GET, PUT, PATCH, DELETE.
- PATCH `add`, `replace`, `remove` with attribute paths, sub-attributes, value
  filters such as `emails[type eq "work"].value`, and the enterprise extension
  URN. Tolerates the shapes Entra ID and Okta actually send (capitalised `op`,
  `"False"` as a string, path-less replace, a manager as a bare string).
- Filtering with `eq` and `and` on `userName`, `externalId`, `displayName`,
  `active` and `id`; pagination with `startIndex` and `count`;
  `excludedAttributes=members` on groups.
- ETags (`W/"<version>"`), `If-Match` on writes with 412 on a stale version,
  `If-None-Match` on reads with 304.
- `ServiceProviderConfig`, `ResourceTypes`, `Schemas`.
- Bearer-token authentication and SCIM error bodies with `scimType`.

Operational: structured logs with `log/slog` (JSON or text) and a request ID
per request, `/healthz` and `/readyz`, graceful shutdown on SIGINT/SIGTERM,
configuration from the environment, a Dockerfile and a compose file.

## Design decisions and trade-offs

**Standard library first.** Routing is `net/http` with method patterns,
logging is `log/slog`, and there is no web framework or ORM. Two dependencies:
`golang-jwt/jwt` for JWT parsing and signature checks, and `jackc/pgx` for
PostgreSQL. I wrote discovery, PKCE, the JWKS cache and the claim checks myself
instead of using an OIDC client library, because those are the parts I wanted
to be able to explain line by line. For a production service I would use a
maintained library for them and keep the tests.

**The algorithm is chosen by the service, never by the token.** The verifier
accepts RS256 only and checks it before looking up a key. That one decision is
what rejects `alg: none` and the HS256 key-confusion attack, where a token is
signed with the public key as an HMAC secret. Tests for both are in
`internal/web/api_test.go` and `internal/oidc/verifier_test.go`.

**JWKS cache: refetch on unknown `kid`, but not more than once per interval.**
Refetching on an unknown key ID is what makes rotation work without a restart.
Left unbounded it also lets anyone make the service call the provider by
sending tokens with made-up key IDs, so refetches are limited to one per
`JWKS_MIN_REFRESH_INTERVAL` (10 s by default). The cost: a token signed with a
key published within that interval of the last refetch is rejected until the
interval passes. Providers publish new keys well before signing with them, so
this should not show in practice. If a refetch fails, the cached keys stay in
use; if there are none, the API answers 503 and not 401, so a provider outage
is not reported to clients as a bad token.

**Sessions are server-side and in memory.** The cookie carries a random ID and
nothing else, so logout really ends the session and no token reaches the
browser. In memory means a restart signs everyone out and the service cannot
run as more than one instance. The store is a small type with five methods;
moving it to PostgreSQL or Redis is contained, but I left it out to keep the
project at a size that can be read in one sitting.

**PATCH is applied to a generic document, then decoded back into the struct.**
SCIM PATCH addresses attributes by path, including paths with filters. Writing
that against typed Go structs means a case per attribute. Instead the resource
is converted to `map[string]any`, the operations are applied by path, and the
result is decoded back into the typed struct and validated. One implementation
covers users, groups and the extension schema. The cost is two extra JSON
round trips per PATCH, which is small next to the database write (see the
PATCH row in the results).

**Optimistic concurrency with a version column.** Every resource has an integer
version that is its ETag. Updates are `UPDATE ... WHERE id = $1 AND version =
$2`. With `If-Match` a mismatch is a 412. Without it, PATCH re-reads and
retries a few times, because identity providers do not send `If-Match` and two
of their workers can touch the same group at once. No row locks are held across
the read and the write.

**Users are stored as JSONB with the filterable attributes in columns.**
`user_name`, `external_id` and `active` are real columns, the first two
indexed, and `userName` uniqueness is a unique index on `lower(user_name)`. The rest of the
resource is a JSONB document. Adding a SCIM attribute is then a struct field,
not a migration. The trade-off is that only the promoted attributes can be
filtered efficiently, which is why the filter grammar is deliberately small.

**Small filter grammar.** `eq` and `and` are what Entra ID and Okta send when
they look up a user or group before creating it. Anything else gets a 400 with
`scimType: invalidFilter`, which the specification allows, instead of a slow
or half-right answer.

**UUIDv7 resource IDs.** Time-ordered IDs let list pagination order by the
primary key, so pages are stable in creation order without a separate sequence,
and inserts go to the right-hand side of the index.

**Group PATCH answers 204.** RFC 7644 allows 200 with the resource or 204.
Microsoft's guidance for Entra asks for 204 on group membership changes, since
returning a large group on every change is wasteful, and Okta accepts either.
The new ETag is still returned as a header.

**A mock provider instead of recorded fixtures.** `internal/mockidp` is a real,
small OpenID Connect provider: discovery, JWKS, authorization endpoint, token
endpoint with PKCE enforced, key rotation. The end-to-end tests drive the whole
login through it with an HTTP client and a cookie jar, and the negative tests
make it issue tokens that are wrong in exactly one way.

## Run it

Requirements: Go 1.25 or newer, and Docker for PostgreSQL. `make` uses whatever
`go` is on the PATH.

```sh
make setup      # download dependencies
make test       # all tests with the race detector, in-memory store
make test-pg    # the same, with the SCIM suite also run against PostgreSQL in Docker
make bench      # the benchmark; writes bench/results.json and bench/RESULTS.md
```

### Try it locally with the mock provider

Two terminals:

```sh
make run-idp    # mock provider on http://localhost:9090
make run        # the service on http://localhost:8080, in-memory store
```

Open <http://localhost:8080>, choose **Sign in**, pick `alice` or `bob` on the
provider's page. `/me` shows the session; **Sign out** ends it.

The API, with a token from the client credentials grant:

```sh
TOKEN=$(curl -s -u reporting-job:local-dev-api-secret http://localhost:9090/token \
  -d grant_type=client_credentials -d scope=directory.read \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/whoami
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/directory/users
```

Leave `-d scope=directory.read` out and the second call returns 403 with
`insufficient_scope`.

SCIM, the way an identity provider's connector would call it:

```sh
SCIM=local-dev-scim-token-change-me-please

curl -s -X POST http://localhost:8080/scim/v2/Users \
  -H "Authorization: Bearer $SCIM" -H "Content-Type: application/scim+json" \
  -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
       "userName":"dana@example.com","externalId":"00u123",
       "name":{"givenName":"Dana","familyName":"Diaz"},
       "emails":[{"value":"dana@example.com","type":"work","primary":true}],
       "active":true}'

curl -s -H "Authorization: Bearer $SCIM" \
  'http://localhost:8080/scim/v2/Users?filter=userName%20eq%20%22dana@example.com%22'

# deactivate, as Entra ID sends it
curl -s -X PATCH http://localhost:8080/scim/v2/Users/<id> \
  -H "Authorization: Bearer $SCIM" -H "Content-Type: application/scim+json" \
  -d '{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
       "Operations":[{"op":"Replace","path":"active","value":"False"}]}'
```

Key rotation: `curl -X POST http://localhost:9090/admin/rotate-keys`, request a
new token, call the API. The first call with the new key can be refused for up
to `JWKS_MIN_REFRESH_INTERVAL` if the cache was refreshed just before; after
that the new key is picked up, and tokens signed with the old key keep working.

### With Docker Compose

```sh
make docker-up      # service, mock provider and PostgreSQL
open http://localhost:8080
make docker-down    # stops the stack and removes its containers, network and volume
```

### Against Entra ID or Okta

Step-by-step setup, including the SCIM connector settings, attribute mappings
and the vendors' SCIM validation tools:

- [docs/entra-setup.md](docs/entra-setup.md)
- [docs/okta-setup.md](docs/okta-setup.md)

### Configuration

All configuration is environment variables; `.env.example` lists every one
with a comment. The ones that matter:

| Variable | Meaning |
|---|---|
| `BASE_URL` | Public URL of the service. Redirect URI is `BASE_URL/auth/callback`. |
| `OIDC_ISSUER` | Issuer URL. Empty runs SCIM only. |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | The application's credentials at the provider. |
| `API_AUDIENCE` | `aud` that API access tokens must carry. Defaults to the client ID. |
| `SCIM_BEARER_TOKEN` | Secret the provider's SCIM connector sends. At least 24 characters. |
| `DATABASE_URL` | PostgreSQL URL. Empty uses the in-memory store. |

The service refuses to start on invalid configuration and reports every
problem at once.

## Tests

`make test-pg` runs 79 test functions, 531 cases counting subtests, with the
race detector; `make test` runs the same functions without the PostgreSQL half
of the SCIM suite (418 cases). The SCIM handler and store tests run against
both stores through the same interface.

What is covered:

- **Unit, table-driven**: PKCE, discovery, the JWKS cache (rotation, rate
  limit, stale-on-error, concurrent lookups), the verifier, the filter parser,
  PATCH paths, configuration.
- **End to end**: the full login against the mock provider, session use,
  logout, return-path handling.
- **SCIM conformance-style**: create, read, replace, PATCH, delete, filters,
  pagination, ETags and error bodies for users and groups, including the
  request shapes Entra ID and Okta document.
- **Negative security tests**: expired token, wrong audience, wrong issuer,
  tampered signature, `alg: none`, HS256 signed with the public key, replayed
  nonce, replayed callback, a stolen code without the PKCE verifier, forged
  session cookie, session fixation, insufficient scope, wrong SCIM token.

## Results

From `bench/RESULTS.md`, written by `make bench`. One run on my laptop (Apple
M4, 10 cores, 16 GB) on 2026-12-28 with the load generator, the service, the
mock provider and PostgreSQL 16 (Docker, default settings, fsync on) all on the
same machine, 4 concurrent clients, HTTP over loopback. No other builds or
containers were running; the 1-minute load average was 4.12 when the run
started (one background editor process uses about one core all the time).

| Step | Calls | Calls/s | p50 ms | p99 ms |
|---|---:|---:|---:|---:|
| Verify an RS256 access token, warm JWKS cache, 1 goroutine | 50,000 | 40,792 | 0.024 | 0.028 |
| Verify an RS256 access token, warm JWKS cache, 4 goroutines | 200,000 | 120,996 | 0.025 | 0.147 |
| `GET /api/v1/whoami` over HTTP with a bearer JWT | 40,000 | 32,520 | 0.103 | 0.321 |
| Provision 10,000 users into an empty database (`POST /Users` each) | 10,000 | 5,393 | 0.692 | 1.801 |
| `GET /Users/{id}`, 10,000 users | 20,000 | 6,854 | 0.459 | 1.784 |
| `GET /Users?filter=userName eq "..."`, 10,000 users | 10,000 | 7,116 | 0.460 | 1.703 |
| `PATCH /Users/{id}` (set `active`), 10,000 users | 10,000 | 3,326 | 1.072 | 2.478 |
| `POST /Users`, 10,000 users | 2,000 | 5,714 | 0.670 | 1.480 |
| `GET /Users/{id}`, 50,000 users | 20,000 | 8,523 | 0.361 | 1.700 |
| `GET /Users?filter=userName eq "..."`, 50,000 users | 10,000 | 8,612 | 0.380 | 1.657 |
| `PATCH /Users/{id}` (set `active`), 50,000 users | 10,000 | 3,906 | 0.908 | 2.317 |
| `POST /Users`, 50,000 users | 2,000 | 6,674 | 0.577 | 1.193 |

Bulk provisioning of 10,000 users took 1.85 s. The provider's JWKS endpoint was
fetched once during the 250,000 token validations. Every step finished with
zero failed calls. An earlier run on 2026-12-20, with other builds keeping the
machine at load 23.6, gave about half these rates (36,078 validations/s, 3.77 s
for the bulk provisioning); this run replaces it.

Reading the numbers:

- Token validation is one RSA-2048 signature check plus claim checks; no
  network is involved once the key is cached.
- PATCH is the slowest SCIM call because it is a read, an in-memory patch and
  a conditional write, each write committed with fsync.
- Going from 10,000 to 50,000 users moves median latencies by a fraction of a
  millisecond. Lookups by ID, by `userName` and by `externalId` are index
  lookups, so that is what should happen; in this run the 50,000-user steps
  were slightly faster, which I read as warm-up or noise, not a real effect.

These are local, single-machine figures. They say nothing about latency over a
real network or about how fast Entra ID or Okta will send provisioning calls;
both pace themselves. `docs/` lists what has to be measured against a real
tenant.

## Known limitations

- **Not yet run against a real Entra ID tenant or Okta org.** Everything here
  is tested against the mock provider and against the request shapes the two
  vendors document. Their SCIM validation tools have not been run. The setup
  documents end with the list of things a real run has to confirm.
- Sessions are in memory: a restart signs everyone out, and the service cannot
  run as several instances behind a load balancer.
- RS256 only. Providers configured for ES256 or PS256 are not supported.
- One issuer. Entra ID's multi-tenant `common` endpoint is not supported.
- A signing key the provider withdraws stays trusted until the next JWKS
  refresh (an unknown `kid` or the cache TTL, one hour by default).
- No refresh tokens, no userinfo call, no back-channel logout, no DPoP.
- SCIM filters support `eq` and `and` only. No `or`, `not`, `co`, `sw`, `pr`,
  no sorting, no `/Bulk`, no `/.search`, no `/Me`.
- `attributes` and `excludedAttributes` are ignored except
  `excludedAttributes=members` on groups.
- A user's `groups` attribute is not returned; membership is read from the
  Group resource. Nested groups are not supported.
- PATCH ignores attributes it does not know instead of rejecting them. That
  is lenient on purpose, since providers send attributes a server may not
  model, but a strict server would answer `invalidPath`.
- Deleting a user removes it from its groups without changing those groups'
  versions, so a cached group ETag stays valid after a member disappears.
- SCIM authentication is one static bearer token from the environment. There
  is no rotation without a restart and no OAuth for the SCIM endpoint.
- No rate limiting and no metrics endpoint.
- The mock provider has no passwords and no consent screen. It exists for
  tests and local demos only.

## License

MIT. See [LICENSE](LICENSE).
