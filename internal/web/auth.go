package web

import (
	"crypto/subtle"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/session"
)

const (
	sessionCookie = "ids_session"
	// loginCookie binds a pending login to the browser that started it.
	loginCookie = "ids_login"
	// loginTTL is how long a user has to finish signing in at the provider.
	loginTTL = 10 * time.Minute
)

// login starts the authorization code flow.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	state := oidc.RandomString(24)
	nonce := oidc.RandomString(24)
	verifier := oidc.NewPKCEVerifier()

	// The nonce and the PKCE verifier never leave the server. Only the
	// state goes to the browser, as a query parameter and in a cookie.
	s.logins.Put(state, session.LoginState{
		Nonce:        nonce,
		CodeVerifier: verifier,
		ReturnTo:     safeReturnPath(r.URL.Query().Get("return_to")),
		ExpiresAt:    time.Now().Add(loginTTL),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     loginCookie,
		Value:    state,
		Path:     "/auth",
		MaxAge:   int(loginTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies(),
		// Lax, not Strict: the callback is a cross-site top-level
		// navigation from the provider, and Strict would withhold the cookie.
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, s.oidc.Client.AuthCodeURL(state, nonce, oidc.PKCEChallengeS256(verifier)), http.StatusFound)
}

// callback finishes the flow: it checks the state, redeems the code,
// validates the ID token and creates the session.
func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.clearCookie(w, loginCookie, "/auth")

	if code := q.Get("error"); code != "" {
		s.log.Info("provider returned an error to the callback", "error", code, "description", q.Get("error_description"))
		plainError(w, http.StatusBadRequest, "Sign-in was not completed (%s).", code)
		return
	}

	// The state must match the cookie set by /auth/login in this browser.
	// Without that, an attacker could feed a victim's browser a callback
	// URL carrying the attacker's own code and sign the victim in as the
	// attacker (login CSRF).
	state := q.Get("state")
	cookie, err := r.Cookie(loginCookie)
	if state == "" || err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		plainError(w, http.StatusBadRequest, "Sign-in state does not match. Start again from /auth/login.")
		return
	}
	// Take removes the entry, so the same callback URL cannot be replayed.
	pending, ok := s.logins.Take(state)
	if !ok {
		plainError(w, http.StatusBadRequest, "This sign-in has expired or was already used. Start again from /auth/login.")
		return
	}
	code := q.Get("code")
	if code == "" {
		plainError(w, http.StatusBadRequest, "The provider did not return an authorization code.")
		return
	}

	tokens, err := s.oidc.Client.Exchange(r.Context(), code, pending.CodeVerifier)
	if err != nil {
		s.log.Warn("code exchange failed", "error", err)
		// A 4xx from the token endpoint is the provider refusing this code.
		// Anything else (no answer, or a 5xx) is the provider failing.
		var tokenErr *oidc.TokenError
		if errors.As(err, &tokenErr) && tokenErr.Status < http.StatusInternalServerError {
			plainError(w, http.StatusBadRequest, "The provider rejected the authorization code (%s).", tokenErr.Code)
			return
		}
		plainError(w, http.StatusBadGateway, "The identity provider could not be reached. Try again.")
		return
	}

	claims, err := s.oidc.IDTokens.VerifyIDToken(r.Context(), tokens.IDToken, s.cfg.OIDCClientID, pending.Nonce)
	if err != nil {
		s.log.Warn("ID token rejected", "reason", err.Error())
		plainError(w, http.StatusUnauthorized, "The identity provider's response could not be verified.")
		return
	}

	// Always issue a fresh session ID at sign-in and drop the old one.
	// Reusing an ID that existed before authentication is session fixation.
	if old, err := r.Cookie(sessionCookie); err == nil {
		s.sessions.Delete(old.Value)
	}
	now := time.Now()
	sess := session.Session{
		ID:        oidc.RandomString(32),
		Subject:   claims.Subject,
		Email:     claims.Email,
		Name:      claims.Name,
		IDToken:   tokens.IDToken,
		CreatedAt: now,
		ExpiresAt: now.Add(s.cfg.SessionTTL),
	}
	if sess.Name == "" {
		sess.Name = claims.PreferredUsername
	}
	s.sessions.Put(sess)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    sess.ID,
		Path:     "/",
		Expires:  sess.ExpiresAt,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
	})
	s.log.Info("user signed in", "sub", claims.Subject)
	http.Redirect(w, r, pending.ReturnTo, http.StatusSeeOther)
}

// logout ends the local session and, when the provider supports it, sends
// the browser to the provider's end-session endpoint as well.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	// SameSite=Lax already keeps the session cookie off cross-site POSTs.
	// The Origin check is a second, independent barrier.
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.cfg.BaseURL {
		plainError(w, http.StatusForbidden, "Cross-origin logout request refused.")
		return
	}

	idToken := ""
	if sess, ok := s.currentSession(r); ok {
		idToken = sess.IDToken
		s.sessions.Delete(sess.ID)
		s.log.Info("user signed out", "sub", sess.Subject)
	}
	s.clearCookie(w, sessionCookie, "/")

	target := s.cfg.BaseURL + "/"
	if idToken != "" {
		if endSession := s.oidc.Client.EndSessionURL(idToken, target); endSession != "" {
			target = endSession
		}
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// me returns the signed-in user. The route is wrapped in requireSession.
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	sess := r.Context().Value(sessionKey).(session.Session)
	writeJSON(w, http.StatusOK, map[string]any{
		"sub":        sess.Subject,
		"email":      sess.Email,
		"name":       sess.Name,
		"expires_at": sess.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

var homeTemplate = template.Must(template.New("home").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>identity-service-go</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 34rem; margin: 4rem auto">
<h1>identity-service-go</h1>
{{if .SignedIn}}
<p>Signed in as <strong>{{.Name}}</strong> ({{.Email}}).</p>
<p><a href="/me">Session details (JSON)</a></p>
<form method="post" action="/auth/logout"><button type="submit">Sign out</button></form>
{{else}}
<p>Not signed in.</p>
<p><a href="/auth/login">Sign in with the identity provider</a></p>
{{end}}
</body></html>`))

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.currentSession(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	homeTemplate.Execute(w, map[string]any{"SignedIn": ok, "Name": sess.Name, "Email": sess.Email})
}

func (s *Server) clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
	})
}

// safeReturnPath accepts only a path on this site as the place to land
// after sign-in. Anything else (an absolute URL, "//evil.example", a
// backslash trick) falls back to "/", which closes the open redirect.
func safeReturnPath(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, `\`) {
		return "/"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return raw
}
