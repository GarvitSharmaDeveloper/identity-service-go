// Package web wires the HTTP surface together: the browser login flow,
// the bearer-protected API, the SCIM endpoints and the middleware around them.
package web

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/config"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/scim"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/session"
)

// Scope required to read the directory through the API.
const ScopeDirectoryRead = "directory.read"

// OIDC groups everything derived from the provider's discovery document.
type OIDC struct {
	Client       *oidc.Client
	Keys         *oidc.KeySet
	IDTokens     *oidc.Verifier // audience: this client
	AccessTokens *oidc.Verifier // audience: this API
}

// ConnectOIDC runs discovery against the configured issuer and builds the
// client and the two verifiers.
func ConnectOIDC(ctx context.Context, cfg config.Config, httpClient *http.Client) (*OIDC, error) {
	provider, err := oidc.Discover(ctx, httpClient, cfg.OIDCIssuer)
	if err != nil {
		return nil, err
	}
	keys := oidc.NewKeySet(provider.JWKSURI, httpClient, oidc.KeySetOptions{
		TTL:                cfg.JWKSCacheTTL,
		MinRefreshInterval: cfg.JWKSMinRefresh,
	})
	verifierOpts := oidc.VerifierOptions{ClockSkew: cfg.ClockSkew}
	return &OIDC{
		Client: &oidc.Client{
			Provider:     provider,
			ClientID:     cfg.OIDCClientID,
			ClientSecret: cfg.OIDCClientSecret,
			AuthMethod:   cfg.OIDCAuthMethod,
			RedirectURL:  cfg.BaseURL + "/auth/callback",
			Scopes:       cfg.OIDCScopes,
			HTTP:         httpClient,
		},
		Keys: keys,
		// The issuer comes from the validated discovery document, so it is
		// byte-for-byte what the provider puts in "iss".
		IDTokens:     oidc.NewVerifier(provider.Issuer, cfg.OIDCClientID, keys, verifierOpts),
		AccessTokens: oidc.NewVerifier(provider.Issuer, cfg.APIAudience, keys, verifierOpts),
	}, nil
}

// Server holds the dependencies of the HTTP handlers.
type Server struct {
	cfg      config.Config
	log      *slog.Logger
	store    scim.Store
	oidc     *OIDC // nil when no provider is configured
	sessions *session.Sessions
	logins   *session.LoginStates
}

// New builds a Server. provider may be nil to run SCIM only.
func New(cfg config.Config, log *slog.Logger, store scim.Store, provider *OIDC) *Server {
	return &Server{
		cfg:      cfg,
		log:      log,
		store:    store,
		oidc:     provider,
		sessions: session.NewSessions(),
		logins:   session.NewLoginStates(),
	}
}

// Handler returns the root handler with all routes and middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.Handle(scim.BasePath+"/", scim.NewHandler(s.store, s.cfg.BaseURL, s.cfg.SCIMBearerToken, s.log))

	if s.oidc != nil {
		mux.HandleFunc("GET /{$}", s.home)
		mux.HandleFunc("GET /auth/login", s.login)
		mux.HandleFunc("GET /auth/callback", s.callback)
		mux.HandleFunc("POST /auth/logout", s.logout)
		mux.Handle("GET /me", s.requireSession(http.HandlerFunc(s.me)))

		mux.Handle("GET /api/v1/whoami", s.requireBearer()(http.HandlerFunc(s.whoami)))
		mux.Handle("GET /api/v1/directory/users", s.requireBearer(ScopeDirectoryRead)(http.HandlerFunc(s.directoryUsers)))
		mux.Handle("GET /api/v1/directory/users/{id}", s.requireBearer(ScopeDirectoryRead)(http.HandlerFunc(s.directoryUser)))
	}

	// Outermost first: a panic anywhere below is recovered, every request
	// gets an ID, and the access log sees the final status.
	return s.recoverPanics(s.requestID(s.accessLog(securityHeaders(mux))))
}

// RunJanitor removes expired sessions and abandoned logins until ctx is
// cancelled. Expired entries are already ignored on read; this only keeps
// memory from growing.
func (s *Server) RunJanitor(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			removed := s.sessions.Sweep() + s.logins.Sweep()
			if removed > 0 {
				s.log.Debug("janitor removed expired entries", "count", removed)
			}
		}
	}
}

// healthz answers "is the process up". It never touches dependencies, so a
// database outage does not make the orchestrator restart a healthy process.
func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// readyz answers "can this instance serve traffic", which needs the store.
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.log.Warn("readiness check failed", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

// oauthError writes an RFC 6750 style JSON error.
func oauthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func plainError(w http.ResponseWriter, status int, format string, args ...any) {
	http.Error(w, fmt.Sprintf(format, args...), status)
}
