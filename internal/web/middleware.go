package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/session"
)

// contextKey is unexported so no other package can read or overwrite the
// values this package stores in a request context.
type contextKey string

const (
	requestIDKey contextKey = "request-id"
	claimsKey    contextKey = "claims"
	sessionKey   contextKey = "session"
)

// recoverPanics turns a panic in a handler into a 500 and a log line
// instead of a dropped connection.
func (s *Server) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic in handler", "panic", fmt.Sprint(rec), "path", r.URL.Path, "stack", string(debug.Stack()))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// requestID tags each request so its log lines can be found together.
func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := oidc.RandomString(9)
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey, id)))
	})
}

// statusRecorder remembers the status code a handler wrote.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (rec *statusRecorder) WriteHeader(status int) {
	rec.status = status
	rec.ResponseWriter.WriteHeader(status)
}

// accessLog writes one structured line per request. It logs the path but
// not the query string: on /auth/callback the query holds the
// authorization code and state.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		id, _ := r.Context().Value(requestIDKey).(string)
		s.log.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", float64(time.Since(start).Microseconds())/1000,
			"request_id", id,
		)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// Responses carry identity data and tokens are involved throughout;
		// nothing here should sit in a shared cache.
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// requireBearer protects an API route. The request must carry a valid
// access token for this API, and the token must hold every listed scope.
// Responses follow RFC 6750 section 3.
func (s *Server) requireBearer(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
			if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
				// No credentials at all: challenge without an error code.
				w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
				oauthError(w, http.StatusUnauthorized, "invalid_request", "a bearer access token is required")
				return
			}

			claims, err := s.oidc.AccessTokens.Verify(r.Context(), strings.TrimSpace(token))
			if errors.Is(err, oidc.ErrKeysUnavailable) {
				// The token may be fine; this service could not check it.
				// That is a 503, not the caller's fault.
				s.log.Error("cannot verify token: JWKS unavailable", "error", err)
				oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "token verification keys are unavailable")
				return
			}
			if err != nil {
				// The reason is logged in full but the client only gets the
				// category, so the response is no oracle for forging tokens.
				s.log.Info("bearer token rejected", "reason", err.Error(), "path", r.URL.Path)
				w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="invalid_token", error_description="`+publicReason(err)+`"`)
				oauthError(w, http.StatusUnauthorized, "invalid_token", publicReason(err))
				return
			}

			for _, scope := range scopes {
				if !claims.HasScope(scope) {
					w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="insufficient_scope", scope="`+strings.Join(scopes, " ")+`"`)
					oauthError(w, http.StatusForbidden, "insufficient_scope", "the token lacks the scope "+scope)
					return
				}
			}

			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey, claims)))
		})
	}
}

// publicReason is the short rejection reason that is safe to return.
func publicReason(err error) string {
	switch {
	case errors.Is(err, oidc.ErrExpired):
		return "the access token expired"
	case errors.Is(err, oidc.ErrWrongAudience):
		return "the access token was not issued for this API"
	case errors.Is(err, oidc.ErrWrongIssuer):
		return "the access token was not issued by the trusted provider"
	default:
		return "the access token is invalid"
	}
}

// requireSession protects a browser route with the session cookie.
func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.currentSession(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":     "login_required",
				"login_url": s.cfg.BaseURL + "/auth/login",
			})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	})
}

// currentSession looks up the session named by the request's cookie.
func (s *Server) currentSession(r *http.Request) (session.Session, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return session.Session{}, false
	}
	return s.sessions.Get(cookie.Value)
}
