# Build stage: compile static binaries.
FROM golang:1.27-alpine AS build
WORKDIR /src

# Dependencies first, so this layer is reused until go.mod changes.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# CGO off gives binaries with no libc dependency; -trimpath keeps local
# paths out of them.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/identityd ./cmd/mockidp

# Runtime stage: the binaries, CA certificates for outbound TLS to the
# identity provider, and an unprivileged user. Nothing else.
FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 app
COPY --from=build /out/identityd /out/mockidp /usr/local/bin/
USER app
EXPOSE 8080
ENTRYPOINT ["identityd"]
