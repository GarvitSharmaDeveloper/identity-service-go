# Benchmark results

Written by `cmd/loadgen`. Do not edit by hand; run `make bench` to regenerate.

- Date: 2026-12-28 22:18:56 -0800
- Command: `make bench`
- Machine: Apple M4, 10 logical cores, 16 GB RAM, darwin/arm64, go1.27.5
- Database: PostgreSQL 16.16 (postgres:16-alpine in Docker, new empty database for this run)
- Concurrent clients: 4
- Load average (1, 5, 15 min) when the run started: 4.12 4.02 6.57, on 10 cores
- Conditions: Load generator, service, mock identity provider and PostgreSQL all on the same machine. HTTP over loopback with keep-alive. Service access log off (LOG_LEVEL=warn). PostgreSQL with default settings, fsync and synchronous_commit on.
- JWKS fetches during the token validation steps: 1 (the cache was warm, so the provider was contacted once)

All figures are from this one local run. Latency is measured in the load generator, per call, and includes the client side of the HTTP exchange.

| Step | What it does | Calls | Clients | Seconds | Calls/s | Mean ms | p50 ms | p95 ms | p99 ms | Max ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `token_validation_1` | Verify an RS256 access token in-process, warm JWKS cache, 1 goroutine | 50000 | 1 | 1.23 | 40792 | 0.024 | 0.024 | 0.025 | 0.028 | 0.268 |
| `token_validation_4` | Verify an RS256 access token in-process, warm JWKS cache, 4 goroutines | 200000 | 4 | 1.65 | 120996 | 0.033 | 0.025 | 0.074 | 0.147 | 0.743 |
| `api_whoami` | GET /api/v1/whoami over HTTP with a bearer JWT (token verified on every request) | 40000 | 4 | 1.23 | 32520 | 0.123 | 0.103 | 0.227 | 0.321 | 2.714 |
| `scim_bulk_provision_10k` | Provision 10,000 users into an empty database, one POST /Users each | 10000 | 4 | 1.85 | 5393 | 0.742 | 0.692 | 1.066 | 1.801 | 9.077 |
| `scim_read_10k` | GET /Users/{id}, random users, 10000 users loaded | 20000 | 4 | 2.92 | 6854 | 0.584 | 0.459 | 1.342 | 1.784 | 12.825 |
| `scim_filter_10k` | GET /Users?filter=userName eq "...", random users, 10000 users loaded | 10000 | 4 | 1.41 | 7116 | 0.562 | 0.460 | 1.290 | 1.703 | 9.710 |
| `scim_patch_10k` | PATCH /Users/{id} toggling active (the deactivate call), random users, 10000 users loaded | 10000 | 4 | 3.01 | 3326 | 1.202 | 1.072 | 2.097 | 2.478 | 9.665 |
| `scim_create_10k` | POST /Users, 10000 users loaded at the start | 2000 | 4 | 0.35 | 5714 | 0.700 | 0.670 | 0.989 | 1.480 | 2.166 |
| `scim_read_50k` | GET /Users/{id}, random users, 50000 users loaded | 20000 | 4 | 2.35 | 8523 | 0.469 | 0.361 | 1.283 | 1.700 | 8.458 |
| `scim_filter_50k` | GET /Users?filter=userName eq "...", random users, 50000 users loaded | 10000 | 4 | 1.16 | 8612 | 0.464 | 0.380 | 1.131 | 1.657 | 10.339 |
| `scim_patch_50k` | PATCH /Users/{id} toggling active (the deactivate call), random users, 50000 users loaded | 10000 | 4 | 2.56 | 3906 | 1.024 | 0.908 | 1.834 | 2.317 | 10.552 |
| `scim_create_50k` | POST /Users, 50000 users loaded at the start | 2000 | 4 | 0.30 | 6674 | 0.599 | 0.577 | 0.813 | 1.193 | 2.444 |

Every step finished with zero failed calls; a step with a failed call aborts the run.

## Run conditions

Idle-machine run of 2026-12-28 (22:18:54 to 22:19:23 PST): no other builds or containers running, laptop on AC power; the PostgreSQL container was created for this run and removed afterwards. One background editor process used about one core throughout. Load average (1, 5, 15 min) at start: 4.12, 4.02, 6.57; at the end: 6.83, 4.70, 6.75 (includes the run's own processes).
