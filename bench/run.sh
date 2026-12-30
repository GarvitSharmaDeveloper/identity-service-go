#!/usr/bin/env bash
# Runs the benchmark: PostgreSQL in Docker, the mock identity provider, the
# service, then the load generator.
#
# Every run gets a database of its own inside the PostgreSQL container, so
# it always starts empty and never touches data from an earlier run. The
# processes started here are stopped on exit, including on failure. The
# container is stopped again only if this script was the one to start it.
# Nothing is deleted; "make pg-rm" removes the container and its data.
set -euo pipefail
cd "$(dirname "$0")/.."

PG_CONTAINER="${PG_CONTAINER:-gs-identity-service-go-pg}"
PG_IMAGE="${PG_IMAGE:-postgres:16-alpine}"
PG_PORT="${PG_PORT:-25433}"
APP_PORT="${APP_PORT:-28080}"
IDP_PORT="${IDP_PORT:-29090}"
CONCURRENCY="${CONCURRENCY:-4}"
SIZES="${SIZES:-10000,50000}"
OUT="${OUT:-bench}"

SCIM_TOKEN="bench-scim-token-0123456789abcdef0123456789"
API_SECRET="bench-api-client-secret"
BENCH_DB="bench_$(date +%Y%m%d_%H%M%S)"
LOG_DIR="bench/logs"
mkdir -p "$LOG_DIR" bin

pids=()
started_container=no
cleanup() {
    for pid in "${pids[@]:-}"; do
        if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
    done
    wait 2>/dev/null || true
    if [ "$started_container" = yes ]; then
        docker stop "$PG_CONTAINER" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

wait_for() { # url, name
    for _ in $(seq 1 100); do
        if curl -fsS -o /dev/null "$1" 2>/dev/null; then return 0; fi
        sleep 0.2
    done
    echo "timed out waiting for $2 at $1" >&2
    return 1
}

psql_in_container() { # database, sql
    docker exec "$PG_CONTAINER" psql -h 127.0.0.1 -U identity -d "$1" -tAc "$2"
}

echo "building binaries"
go build -o bin/ ./cmd/...

if [ "$(docker inspect -f '{{.State.Running}}' "$PG_CONTAINER" 2>/dev/null || true)" = "true" ]; then
    echo "using the running container $PG_CONTAINER"
elif docker inspect "$PG_CONTAINER" >/dev/null 2>&1; then
    echo "starting the existing container $PG_CONTAINER"
    docker start "$PG_CONTAINER" >/dev/null
    started_container=yes
else
    echo "creating $PG_CONTAINER from $PG_IMAGE on 127.0.0.1:$PG_PORT"
    docker run -d --name "$PG_CONTAINER" \
        -e POSTGRES_USER=identity -e POSTGRES_PASSWORD=identity -e POSTGRES_DB=identity \
        -p "127.0.0.1:$PG_PORT:5432" "$PG_IMAGE" >/dev/null
    started_container=yes
fi
for _ in $(seq 1 60); do
    # pg_isready can report success during the image's first-start
    # restart; a real query over TCP cannot.
    if psql_in_container identity 'select 1' >/dev/null 2>&1; then break; fi
    sleep 0.5
done
PG_VERSION="$(psql_in_container identity 'show server_version')"
psql_in_container identity "CREATE DATABASE $BENCH_DB" >/dev/null
echo "benchmark database: $BENCH_DB"

MOCKIDP_LISTEN_ADDR="127.0.0.1:$IDP_PORT" \
MOCKIDP_ISSUER="http://127.0.0.1:$IDP_PORT" \
MOCKIDP_APP_URL="http://127.0.0.1:$APP_PORT" \
MOCKIDP_API_CLIENT_SECRET="$API_SECRET" \
    bin/mockidp >"$LOG_DIR/mockidp.log" 2>&1 &
pids+=($!)
wait_for "http://127.0.0.1:$IDP_PORT/.well-known/openid-configuration" "mock identity provider"

LISTEN_ADDR="127.0.0.1:$APP_PORT" \
BASE_URL="http://127.0.0.1:$APP_PORT" \
OIDC_ISSUER="http://127.0.0.1:$IDP_PORT" \
OIDC_CLIENT_ID="identity-service" \
OIDC_CLIENT_SECRET="local-dev-client-secret" \
API_AUDIENCE="api://identity-service" \
SCIM_BEARER_TOKEN="$SCIM_TOKEN" \
DATABASE_URL="postgres://identity:identity@127.0.0.1:$PG_PORT/$BENCH_DB?sslmode=disable" \
LOG_LEVEL=warn \
    bin/identityd >"$LOG_DIR/identityd.log" 2>&1 &
pids+=($!)
wait_for "http://127.0.0.1:$APP_PORT/readyz" "identity service"

bin/loadgen \
    -app "http://127.0.0.1:$APP_PORT" \
    -idp "http://127.0.0.1:$IDP_PORT" \
    -scim-token "$SCIM_TOKEN" \
    -client-secret "$API_SECRET" \
    -concurrency "$CONCURRENCY" \
    -sizes "$SIZES" \
    -database "PostgreSQL $PG_VERSION ($PG_IMAGE in Docker, new empty database for this run)" \
    -command "${BENCH_COMMAND:-make bench}" \
    -out "$OUT"
