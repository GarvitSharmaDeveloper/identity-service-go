// Package config reads the service configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"
)

// Config is everything the service needs to start.
type Config struct {
	ListenAddr      string
	BaseURL         string // public URL of this service, no trailing slash
	LogLevel        slog.Level
	LogFormat       string // "json" or "text"
	ShutdownTimeout time.Duration

	// OIDC relying party. Leaving OIDCIssuer empty turns the login flow and
	// the bearer-protected API off, which is handy when only the SCIM side
	// is being tested against an identity provider.
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCAuthMethod   string
	OIDCScopes       []string
	APIAudience      string
	ClockSkew        time.Duration
	JWKSCacheTTL     time.Duration
	JWKSMinRefresh   time.Duration
	SessionTTL       time.Duration

	SCIMBearerToken string
	DatabaseURL     string // empty selects the in-memory store
}

// minSCIMTokenLength rejects placeholder tokens such as "secret" or "changeme".
const minSCIMTokenLength = 24

// Load builds a Config from getenv, which is os.Getenv in production and a
// map lookup in tests. All problems are reported together.
func Load(getenv func(string) string) (Config, error) {
	var problems []string
	fail := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	str := func(key, fallback string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return fallback
	}
	duration := func(key string, fallback time.Duration) time.Duration {
		raw := strings.TrimSpace(getenv(key))
		if raw == "" {
			return fallback
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			fail("%s: %q is not a positive duration such as 30s or 8h", key, raw)
			return fallback
		}
		return d
	}

	cfg := Config{
		ListenAddr:       str("LISTEN_ADDR", ":8080"),
		BaseURL:          strings.TrimRight(str("BASE_URL", "http://localhost:8080"), "/"),
		LogFormat:        strings.ToLower(str("LOG_FORMAT", "json")),
		ShutdownTimeout:  duration("SHUTDOWN_TIMEOUT", 15*time.Second),
		OIDCIssuer:       strings.TrimRight(str("OIDC_ISSUER", ""), "/"),
		OIDCClientID:     str("OIDC_CLIENT_ID", ""),
		OIDCClientSecret: str("OIDC_CLIENT_SECRET", ""),
		OIDCAuthMethod:   str("OIDC_CLIENT_AUTH_METHOD", "client_secret_basic"),
		OIDCScopes:       strings.Fields(str("OIDC_SCOPES", "openid profile email")),
		ClockSkew:        duration("OIDC_CLOCK_SKEW", 60*time.Second),
		JWKSCacheTTL:     duration("JWKS_CACHE_TTL", time.Hour),
		JWKSMinRefresh:   duration("JWKS_MIN_REFRESH_INTERVAL", 10*time.Second),
		SessionTTL:       duration("SESSION_TTL", 8*time.Hour),
		SCIMBearerToken:  str("SCIM_BEARER_TOKEN", ""),
		DatabaseURL:      str("DATABASE_URL", ""),
	}
	// An access token for this API usually names the API, not the client,
	// as its audience; fall back to the client ID when nothing is set.
	cfg.APIAudience = str("API_AUDIENCE", cfg.OIDCClientID)

	if err := cfg.LogLevel.UnmarshalText([]byte(str("LOG_LEVEL", "info"))); err != nil {
		fail("LOG_LEVEL: must be debug, info, warn or error")
	}
	if cfg.LogFormat != "json" && cfg.LogFormat != "text" {
		fail("LOG_FORMAT: must be json or text")
	}
	if u, err := url.Parse(cfg.BaseURL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		fail("BASE_URL: %q is not an absolute http(s) URL", cfg.BaseURL)
	}
	if len(cfg.SCIMBearerToken) < minSCIMTokenLength {
		fail("SCIM_BEARER_TOKEN: required, at least %d characters (try: openssl rand -hex 32)", minSCIMTokenLength)
	}

	if cfg.OIDCIssuer != "" {
		if cfg.OIDCClientID == "" {
			fail("OIDC_CLIENT_ID: required when OIDC_ISSUER is set")
		}
		if cfg.OIDCAuthMethod != "client_secret_basic" && cfg.OIDCAuthMethod != "client_secret_post" {
			fail("OIDC_CLIENT_AUTH_METHOD: must be client_secret_basic or client_secret_post")
		}
		hasOpenID := false
		for _, s := range cfg.OIDCScopes {
			hasOpenID = hasOpenID || s == "openid"
		}
		if !hasOpenID {
			fail("OIDC_SCOPES: must include openid")
		}
	}

	if len(problems) > 0 {
		return Config{}, errors.New("invalid configuration:\n  " + strings.Join(problems, "\n  "))
	}
	return cfg, nil
}

// OIDCEnabled reports whether a provider is configured.
func (c Config) OIDCEnabled() bool { return c.OIDCIssuer != "" }

// SecureCookies reports whether cookies should carry the Secure flag.
// Plain http is only expected on localhost during development.
func (c Config) SecureCookies() bool { return strings.HasPrefix(c.BaseURL, "https://") }
