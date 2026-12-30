# Uses whatever "go" is on PATH. Go 1.25 or newer (the PostgreSQL driver
# needs it); an older Go downloads the right toolchain by itself.

GO      ?= go
PG_NAME ?= gs-identity-service-go-pg
PG_PORT ?= 25433
PG_URL   = postgres://identity:identity@127.0.0.1:$(PG_PORT)/identity?sslmode=disable

.PHONY: setup build test test-pg cover vet fmt bench bench-quick run-idp run \
        pg-up pg-down pg-rm docker-up docker-down clean

setup: ## download dependencies
	$(GO) mod download

build: ## build the three binaries into bin/
	$(GO) build -o bin/ ./cmd/...

test: ## all tests with the race detector; the PostgreSQL half of the SCIM suite is skipped
	$(GO) test -race -count=1 ./...

test-pg: pg-up ## all tests, with the SCIM suite also run against PostgreSQL
	TEST_DATABASE_URL='$(PG_URL)' $(GO) test -race -count=1 ./...

cover: ## coverage per package
	$(GO) test -count=1 -cover ./...

vet:
	$(GO) vet ./...
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:"; gofmt -l .; exit 1)

fmt:
	gofmt -w .

bench: ## full benchmark; writes bench/results.json and bench/RESULTS.md
	BENCH_COMMAND='make bench' ./bench/run.sh

bench-quick: ## the same steps on 1,000 and 5,000 users, to check the harness; writes to bench/quick/
	BENCH_COMMAND='make bench-quick' SIZES=1000,5000 OUT=bench/quick ./bench/run.sh

pg-up: ## start the PostgreSQL container used by test-pg and bench, creating it if needed
	@if [ "$$(docker inspect -f '{{.State.Running}}' $(PG_NAME) 2>/dev/null)" = "true" ]; then \
		echo "$(PG_NAME) is running"; \
	elif docker inspect $(PG_NAME) >/dev/null 2>&1; then \
		docker start $(PG_NAME) >/dev/null && echo "started $(PG_NAME)"; \
	else \
		docker run -d --name $(PG_NAME) -e POSTGRES_USER=identity -e POSTGRES_PASSWORD=identity \
			-e POSTGRES_DB=identity -p 127.0.0.1:$(PG_PORT):5432 postgres:16-alpine >/dev/null \
			&& echo "created $(PG_NAME) on 127.0.0.1:$(PG_PORT)"; \
	fi
	@for i in $$(seq 1 60); do \
		docker exec $(PG_NAME) psql -h 127.0.0.1 -U identity -d identity -tAc 'select 1' >/dev/null 2>&1 && exit 0; \
		sleep 0.5; \
	done; echo "PostgreSQL did not become ready" >&2; exit 1

pg-down: ## stop the PostgreSQL container, keeping its data
	docker stop $(PG_NAME)

pg-rm: ## remove the PostgreSQL container and everything in it, benchmark databases included
	docker rm -f -v $(PG_NAME)

run-idp: ## the mock identity provider on :9090
	$(GO) run ./cmd/mockidp

run: ## the service on :8080 against the mock provider, in-memory store
	OIDC_ISSUER=http://localhost:9090 OIDC_CLIENT_ID=identity-service \
	OIDC_CLIENT_SECRET=local-dev-client-secret API_AUDIENCE=api://identity-service \
	SCIM_BEARER_TOKEN=local-dev-scim-token-change-me-please LOG_FORMAT=text \
	$(GO) run ./cmd/identityd

docker-up: ## service, mock provider and PostgreSQL with docker compose
	docker compose up --build -d

docker-down: ## stop the compose stack and remove its containers, network and volume
	docker compose down -v

clean: ## remove build output and benchmark scratch files
	rm -rf bin bench/logs bench/quick
