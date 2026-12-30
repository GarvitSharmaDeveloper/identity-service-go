package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

const goodToken = "0123456789abcdef0123456789abcdef"

func TestLoad(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		wantErr string // substring of the error; empty means success
		check   func(t *testing.T, cfg Config)
	}{
		{
			name: "defaults with SCIM only",
			env:  map[string]string{"SCIM_BEARER_TOKEN": goodToken},
			check: func(t *testing.T, cfg Config) {
				if cfg.ListenAddr != ":8080" || cfg.BaseURL != "http://localhost:8080" {
					t.Errorf("listen %q, base %q", cfg.ListenAddr, cfg.BaseURL)
				}
				if cfg.OIDCEnabled() {
					t.Error("OIDC enabled without an issuer")
				}
				if cfg.SessionTTL != 8*time.Hour || cfg.ClockSkew != time.Minute {
					t.Errorf("session TTL %v, clock skew %v", cfg.SessionTTL, cfg.ClockSkew)
				}
				if cfg.LogLevel != slog.LevelInfo || cfg.LogFormat != "json" {
					t.Errorf("log level %v, format %q", cfg.LogLevel, cfg.LogFormat)
				}
				if cfg.SecureCookies() {
					t.Error("Secure cookies on plain http")
				}
			},
		},
		{
			name: "full OIDC configuration",
			env: map[string]string{
				"SCIM_BEARER_TOKEN": goodToken,
				"BASE_URL":          "https://id.example.com/",
				"OIDC_ISSUER":       "https://login.microsoftonline.com/tenant/v2.0/",
				"OIDC_CLIENT_ID":    "client-1",
				"API_AUDIENCE":      "api://identity-service",
				"OIDC_SCOPES":       "openid  profile",
				"SESSION_TTL":       "30m",
				"LOG_LEVEL":         "debug",
				"LOG_FORMAT":        "TEXT",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.BaseURL != "https://id.example.com" {
					t.Errorf("trailing slash not trimmed from BASE_URL: %q", cfg.BaseURL)
				}
				if cfg.OIDCIssuer != "https://login.microsoftonline.com/tenant/v2.0" {
					t.Errorf("issuer = %q", cfg.OIDCIssuer)
				}
				if !cfg.OIDCEnabled() || !cfg.SecureCookies() {
					t.Error("OIDC or Secure cookies not enabled")
				}
				if len(cfg.OIDCScopes) != 2 || cfg.APIAudience != "api://identity-service" {
					t.Errorf("scopes %v, audience %q", cfg.OIDCScopes, cfg.APIAudience)
				}
				if cfg.SessionTTL != 30*time.Minute || cfg.LogLevel != slog.LevelDebug || cfg.LogFormat != "text" {
					t.Errorf("session TTL %v, level %v, format %q", cfg.SessionTTL, cfg.LogLevel, cfg.LogFormat)
				}
			},
		},
		{
			name: "API audience falls back to the client ID",
			env:  map[string]string{"SCIM_BEARER_TOKEN": goodToken, "OIDC_ISSUER": "https://idp.example", "OIDC_CLIENT_ID": "client-1"},
			check: func(t *testing.T, cfg Config) {
				if cfg.APIAudience != "client-1" {
					t.Errorf("audience = %q", cfg.APIAudience)
				}
			},
		},
		{name: "missing SCIM token", env: map[string]string{}, wantErr: "SCIM_BEARER_TOKEN"},
		{name: "short SCIM token", env: map[string]string{"SCIM_BEARER_TOKEN": "changeme"}, wantErr: "SCIM_BEARER_TOKEN"},
		{
			name:    "issuer without a client ID",
			env:     map[string]string{"SCIM_BEARER_TOKEN": goodToken, "OIDC_ISSUER": "https://idp.example"},
			wantErr: "OIDC_CLIENT_ID",
		},
		{
			name:    "scopes without openid",
			env:     map[string]string{"SCIM_BEARER_TOKEN": goodToken, "OIDC_ISSUER": "https://idp.example", "OIDC_CLIENT_ID": "c", "OIDC_SCOPES": "profile email"},
			wantErr: "OIDC_SCOPES",
		},
		{
			name:    "unknown client auth method",
			env:     map[string]string{"SCIM_BEARER_TOKEN": goodToken, "OIDC_ISSUER": "https://idp.example", "OIDC_CLIENT_ID": "c", "OIDC_CLIENT_AUTH_METHOD": "private_key_jwt"},
			wantErr: "OIDC_CLIENT_AUTH_METHOD",
		},
		{name: "bad duration", env: map[string]string{"SCIM_BEARER_TOKEN": goodToken, "SESSION_TTL": "eight hours"}, wantErr: "SESSION_TTL"},
		{name: "negative duration", env: map[string]string{"SCIM_BEARER_TOKEN": goodToken, "SESSION_TTL": "-5m"}, wantErr: "SESSION_TTL"},
		{name: "bad log level", env: map[string]string{"SCIM_BEARER_TOKEN": goodToken, "LOG_LEVEL": "loud"}, wantErr: "LOG_LEVEL"},
		{name: "relative base URL", env: map[string]string{"SCIM_BEARER_TOKEN": goodToken, "BASE_URL": "localhost:8080"}, wantErr: "BASE_URL"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(func(key string) string { return tc.env[key] })
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one mentioning %s", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tc.check(t, cfg)
		})
	}
}

func TestLoadReportsEveryProblemAtOnce(t *testing.T) {
	_, err := Load(func(key string) string {
		return map[string]string{"LOG_LEVEL": "loud", "SESSION_TTL": "soon"}[key]
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"LOG_LEVEL", "SESSION_TTL", "SCIM_BEARER_TOKEN"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s: %v", want, err)
		}
	}
}
