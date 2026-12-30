package web_test

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The full browser journey, with redirects followed the way a browser does.
func TestLoginFlowEndToEnd(t *testing.T) {
	e := newEnv(t)
	b := e.browser()

	// Not signed in yet.
	resp, body := e.get(b, e.appURL+"/me")
	if resp.StatusCode != http.StatusUnauthorized || decode(t, body)["error"] != "login_required" {
		t.Fatalf("GET /me before login: %d %s", resp.StatusCode, body)
	}
	resp, body = e.get(b, e.appURL+"/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Not signed in") {
		t.Fatalf("home page before login: %d %s", resp.StatusCode, body)
	}

	// /auth/login -> provider /authorize -> /auth/callback -> /me
	resp, body = e.get(b, e.appURL+"/auth/login?return_to=/me")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login flow ended with %d: %s", resp.StatusCode, body)
	}
	if got := resp.Request.URL.String(); got != e.appURL+"/me" {
		t.Fatalf("flow ended at %s, want %s/me", got, e.appURL)
	}
	me := decode(t, body)
	if me["sub"] != "00u-alice" || me["email"] != "alice@example.com" || me["name"] != "Alice Admin" {
		t.Fatalf("session identity = %v", me)
	}

	// The session persists across requests.
	resp, body = e.get(b, e.appURL+"/")
	if !strings.Contains(body, "Alice Admin") {
		t.Fatalf("home page after login does not greet the user: %s", body)
	}

	// Logout: local session dropped, browser sent through the provider's
	// end-session endpoint and back to the home page.
	req, _ := http.NewRequest(http.MethodPost, e.appURL+"/auth/logout", nil)
	req.Header.Set("Origin", e.appURL)
	resp, body = e.send(b, req)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Not signed in") {
		t.Fatalf("after logout: %d %s", resp.StatusCode, body)
	}
	resp, _ = e.get(b, e.appURL+"/me")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /me after logout: status %d, want 401", resp.StatusCode)
	}
}

// The same flow one hop at a time, checking what each hop carries.
func TestLoginFlowStepByStep(t *testing.T) {
	e := newEnv(t)
	b := e.manualBrowser()

	// Hop 1: the service redirects to the provider.
	resp, _ := e.get(b, e.appURL+"/auth/login")
	authorize := e.location(resp)
	q := authorize.Query()
	if !strings.HasPrefix(authorize.String(), e.idp.Issuer()+"/authorize?") {
		t.Fatalf("redirected to %s, want the discovered authorization endpoint", authorize)
	}
	want := map[string]string{
		"response_type":         "code",
		"client_id":             clientID,
		"redirect_uri":          e.appURL + "/auth/callback",
		"scope":                 "openid profile email",
		"code_challenge_method": "S256",
	}
	for key, value := range want {
		if q.Get(key) != value {
			t.Errorf("authorization request %s = %q, want %q", key, q.Get(key), value)
		}
	}
	for _, key := range []string{"state", "nonce", "code_challenge"} {
		if len(q.Get(key)) < 32 {
			t.Errorf("authorization request %s = %q, want at least 32 random characters", key, q.Get(key))
		}
	}
	// The verifier itself must never be sent to the browser.
	if q.Has("code_verifier") {
		t.Error("the PKCE verifier was put in the authorization request")
	}
	loginCookie := cookieNamed(resp, "ids_login")
	if loginCookie == nil || loginCookie.Value != q.Get("state") || !loginCookie.HttpOnly || loginCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("login cookie = %+v, want HttpOnly, SameSite=Lax and equal to the state", loginCookie)
	}

	// Hop 2: the provider redirects back with a code and the same state.
	resp, _ = e.get(b, authorize.String())
	callback := e.location(resp)
	if callback.Query().Get("state") != q.Get("state") || callback.Query().Get("code") == "" {
		t.Fatalf("callback = %s", callback)
	}

	// Hop 3: the service redeems the code and sets the session cookie.
	resp, _ = e.get(b, callback.String())
	if resp.StatusCode != http.StatusSeeOther || e.location(resp).Path != "/" {
		t.Fatalf("callback answered %d -> %s, want 303 -> /", resp.StatusCode, resp.Header.Get("Location"))
	}
	session := cookieNamed(resp, "ids_session")
	if session == nil {
		t.Fatal("no session cookie set")
	}
	if !session.HttpOnly || session.SameSite != http.SameSiteLaxMode || session.Path != "/" {
		t.Errorf("session cookie = %+v, want HttpOnly, SameSite=Lax, Path=/", session)
	}
	if len(session.Value) < 43 {
		t.Errorf("session ID has %d characters, want at least 43 (256 bits)", len(session.Value))
	}
	// The cookie is an opaque ID: no token or claim may be inside it.
	if strings.Contains(session.Value, ".") || strings.Contains(session.Value, "alice") {
		t.Errorf("session cookie looks like it carries data: %q", session.Value)
	}
	if cleared := cookieNamed(resp, "ids_login"); cleared == nil || cleared.MaxAge >= 0 {
		t.Errorf("login cookie not cleared after the callback: %+v", cleared)
	}

	// The access log must not contain the authorization code or the state.
	logs := e.logs.String()
	for _, secret := range []string{callback.Query().Get("code"), q.Get("state"), q.Get("nonce")} {
		if strings.Contains(logs, secret) {
			t.Errorf("log output contains a value from the callback query: %q", secret)
		}
	}
}

func TestCallbackRejects(t *testing.T) {
	cases := []struct {
		name string
		// attack receives a fresh environment and a browser that has
		// started a login, and returns the request to send to the callback.
		attack     func(e *env, b *http.Client, callback *url.URL) *http.Request
		wantStatus int
	}{
		{
			name: "state that differs from the one this browser started with",
			attack: func(e *env, b *http.Client, callback *url.URL) *http.Request {
				q := callback.Query()
				q.Set("state", "a-state-the-attacker-made-up")
				callback.RawQuery = q.Encode()
				req, _ := http.NewRequest(http.MethodGet, callback.String(), nil)
				return req
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			// Login CSRF: the attacker completes a login in their own
			// browser and feeds the resulting callback URL to the victim,
			// whose browser never started a login and has no login cookie.
			name: "callback opened in a browser that never started the login",
			attack: func(e *env, b *http.Client, callback *url.URL) *http.Request {
				b.Jar = nil
				req, _ := http.NewRequest(http.MethodGet, callback.String(), nil)
				return req
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "no state at all",
			attack: func(e *env, b *http.Client, callback *url.URL) *http.Request {
				q := callback.Query()
				q.Del("state")
				callback.RawQuery = q.Encode()
				req, _ := http.NewRequest(http.MethodGet, callback.String(), nil)
				return req
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "no code",
			attack: func(e *env, b *http.Client, callback *url.URL) *http.Request {
				q := callback.Query()
				q.Del("code")
				callback.RawQuery = q.Encode()
				req, _ := http.NewRequest(http.MethodGet, callback.String(), nil)
				return req
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "code the provider never issued",
			attack: func(e *env, b *http.Client, callback *url.URL) *http.Request {
				q := callback.Query()
				q.Set("code", "forged-authorization-code")
				callback.RawQuery = q.Encode()
				req, _ := http.NewRequest(http.MethodGet, callback.String(), nil)
				return req
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "provider reports that the user denied access",
			attack: func(e *env, b *http.Client, callback *url.URL) *http.Request {
				q := url.Values{"error": {"access_denied"}, "state": {callback.Query().Get("state")}}
				callback.RawQuery = q.Encode()
				req, _ := http.NewRequest(http.MethodGet, callback.String(), nil)
				return req
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "provider unreachable during the code exchange",
			attack: func(e *env, b *http.Client, callback *url.URL) *http.Request {
				e.idpDown.Store(true)
				req, _ := http.NewRequest(http.MethodGet, callback.String(), nil)
				return req
			},
			wantStatus: http.StatusBadGateway,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			b := e.manualBrowser()
			callback := e.startLogin(b)

			resp, body := e.send(b, tc.attack(e, b, callback))
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, tc.wantStatus, body)
			}
			if cookieNamed(resp, "ids_session") != nil {
				t.Fatal("a session cookie was set for a rejected callback")
			}
		})
	}
}

// The provider is made to issue ID tokens a correct one never would. The
// service must refuse each and create no session.
func TestCallbackRejectsBadIDTokens(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(claims jwt.MapClaims)
	}{
		{"nonce from a different login (replayed ID token)", func(c jwt.MapClaims) { c["nonce"] = "nonce-captured-from-an-earlier-login" }},
		{"no nonce", func(c jwt.MapClaims) { delete(c, "nonce") }},
		{"audience is another client", func(c jwt.MapClaims) { c["aud"] = "some-other-client" }},
		{"issuer is another provider", func(c jwt.MapClaims) { c["iss"] = "https://evil.example" }},
		{"expired", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-10 * time.Minute).Unix() }},
		{"no expiry", func(c jwt.MapClaims) { delete(c, "exp") }},
		{"no subject", func(c jwt.MapClaims) { delete(c, "sub") }},
		{"not valid yet", func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(10 * time.Minute).Unix() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.idp.SetIDTokenMutator(tc.mutate)
			b := e.manualBrowser()

			resp, body := e.get(b, e.startLogin(b).String())
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401; body: %s", resp.StatusCode, body)
			}
			if cookieNamed(resp, "ids_session") != nil {
				t.Fatal("a session cookie was set although the ID token was rejected")
			}
			// The page tells the user nothing about why; the log does.
			if strings.Contains(body, "nonce") || strings.Contains(body, "audience") {
				t.Errorf("error page leaks the validation detail: %s", body)
			}
			if !strings.Contains(e.logs.String(), "ID token rejected") {
				t.Error("the rejection was not logged")
			}
		})
	}
}

func TestCallbackCannotBeReplayed(t *testing.T) {
	e := newEnv(t)
	b := e.manualBrowser()
	callback := e.startLogin(b)

	first, _ := e.get(b, callback.String())
	if first.StatusCode != http.StatusSeeOther {
		t.Fatalf("first callback: status %d, want 303", first.StatusCode)
	}

	// Replay the identical URL. The browser no longer has the login
	// cookie, so put it back by hand: the point is to show the server
	// refuses a second use of the state on its own.
	req, _ := http.NewRequest(http.MethodGet, callback.String(), nil)
	req.AddCookie(&http.Cookie{Name: "ids_login", Value: callback.Query().Get("state")})
	second, body := e.send(&http.Client{CheckRedirect: b.CheckRedirect}, req)
	if second.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed callback: status %d, want 400; body: %s", second.StatusCode, body)
	}
	if cookieNamed(second, "ids_session") != nil {
		t.Fatal("the replayed callback created a second session")
	}
}

// PKCE: an authorization code stolen in transit is useless without the
// verifier, which never left the server.
func TestStolenCodeCannotBeRedeemedWithoutPKCEVerifier(t *testing.T) {
	e := newEnv(t)

	redeem := func(code string, verifier string) (int, map[string]any) {
		form := url.Values{
			"grant_type":   {"authorization_code"},
			"code":         {code},
			"redirect_uri": {e.appURL + "/auth/callback"},
		}
		if verifier != "" {
			form.Set("code_verifier", verifier)
		}
		req, _ := http.NewRequest(http.MethodPost, e.idp.Issuer()+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// Assume the worst: the thief even has the client secret.
		req.SetBasicAuth(clientID, clientSecret)
		resp, body := e.send(http.DefaultClient, req)
		return resp.StatusCode, decode(t, body)
	}

	cases := []struct {
		name     string
		verifier string
	}{
		{"missing PKCE verifier", ""},
		{"guessed PKCE verifier", "a-verifier-the-attacker-guessed-0123456789abcdef"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := e.manualBrowser()
			callback := e.startLogin(b)

			status, body := redeem(callback.Query().Get("code"), tc.verifier)
			if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
				t.Fatalf("provider answered %d %v, want 400 invalid_grant", status, body)
			}
			if body["id_token"] != nil || body["access_token"] != nil {
				t.Fatal("tokens were issued without the PKCE verifier")
			}
		})
	}

	t.Run("challenge is the SHA-256 of a verifier, not the verifier", func(t *testing.T) {
		b := e.manualBrowser()
		resp, _ := e.get(b, e.appURL+"/auth/login")
		challenge := e.location(resp).Query().Get("code_challenge")
		raw, err := base64.RawURLEncoding.DecodeString(challenge)
		if err != nil || len(raw) != sha256.Size {
			t.Fatalf("code_challenge %q is not a base64url SHA-256 digest", challenge)
		}
	})
}

func TestReturnToCannotRedirectOffSite(t *testing.T) {
	cases := []struct {
		returnTo string
		wantPath string
	}{
		{"/me", "/me"},
		{"", "/"},
		{"https://evil.example/phish", "/"},
		{"//evil.example/phish", "/"},
		{`/\evil.example`, "/"},
		{"javascript:alert(1)", "/"},
		{"me", "/"},
	}
	for _, tc := range cases {
		t.Run(tc.returnTo, func(t *testing.T) {
			e := newEnv(t)
			b := e.manualBrowser()

			resp, _ := e.get(b, e.appURL+"/auth/login?return_to="+url.QueryEscape(tc.returnTo))
			resp, _ = e.get(b, e.location(resp).String())
			resp, _ = e.get(b, e.location(resp).String())

			target := e.location(resp)
			if target.Host != strings.TrimPrefix(e.appURL, "http://") || target.Path != tc.wantPath {
				t.Fatalf("after login the browser is sent to %s, want %s%s", target, e.appURL, tc.wantPath)
			}
		})
	}
}

func TestLoginIssuesAFreshSessionID(t *testing.T) {
	e := newEnv(t)
	b := e.signIn()
	appURL, _ := url.Parse(e.appURL)

	sessionID := func() string {
		for _, c := range b.Jar.Cookies(appURL) {
			if c.Name == "ids_session" {
				return c.Value
			}
		}
		return ""
	}
	first := sessionID()
	if first == "" {
		t.Fatal("no session cookie after sign-in")
	}

	// Signing in again must not keep the old ID alive (session fixation).
	e.get(b, e.appURL+"/auth/login")
	second := sessionID()
	if second == "" || second == first {
		t.Fatalf("session ID after a second login = %q, want a new one", second)
	}

	req, _ := http.NewRequest(http.MethodGet, e.appURL+"/me", nil)
	req.AddCookie(&http.Cookie{Name: "ids_session", Value: first})
	resp, _ := e.send(http.DefaultClient, req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the pre-login session ID still works: status %d", resp.StatusCode)
	}
}

func TestLogout(t *testing.T) {
	e := newEnv(t)

	t.Run("cross-origin request is refused and the session survives", func(t *testing.T) {
		b := e.signIn()
		req, _ := http.NewRequest(http.MethodPost, e.appURL+"/auth/logout", nil)
		req.Header.Set("Origin", "https://evil.example")
		resp, _ := e.send(b, req)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if resp, _ := e.get(b, e.appURL+"/me"); resp.StatusCode != http.StatusOK {
			t.Fatalf("session was ended by a cross-origin request: /me returned %d", resp.StatusCode)
		}
	})

	t.Run("logout must be a POST", func(t *testing.T) {
		b := e.signIn()
		resp, _ := e.get(b, e.appURL+"/auth/logout")
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET /auth/logout: status %d, want 405", resp.StatusCode)
		}
	})

	t.Run("the session ID is dead on the server after logout", func(t *testing.T) {
		b := e.signIn()
		appURL, _ := url.Parse(e.appURL)
		var stolen *http.Cookie
		for _, c := range b.Jar.Cookies(appURL) {
			if c.Name == "ids_session" {
				stolen = c
			}
		}

		manual := e.manualBrowser()
		manual.Jar = b.Jar
		req, _ := http.NewRequest(http.MethodPost, e.appURL+"/auth/logout", nil)
		resp, _ := e.send(manual, req)

		// The browser is sent to the provider's end-session endpoint with
		// the ID token as a hint and a way back.
		target := e.location(resp)
		if !strings.HasPrefix(target.String(), e.idp.Issuer()+"/logout?") {
			t.Fatalf("logout redirected to %s, want the provider's end_session_endpoint", target)
		}
		if target.Query().Get("id_token_hint") == "" || target.Query().Get("post_logout_redirect_uri") != e.appURL+"/" {
			t.Errorf("end-session request = %s", target.RawQuery)
		}
		if cleared := cookieNamed(resp, "ids_session"); cleared == nil || cleared.MaxAge >= 0 {
			t.Errorf("session cookie not cleared: %+v", cleared)
		}

		// A copy of the cookie taken before logout no longer works.
		req, _ = http.NewRequest(http.MethodGet, e.appURL+"/me", nil)
		req.AddCookie(stolen)
		if resp, _ := e.send(http.DefaultClient, req); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("session cookie copied before logout still works: status %d", resp.StatusCode)
		}
	})

	t.Run("logout without a session just goes home", func(t *testing.T) {
		manual := e.manualBrowser()
		req, _ := http.NewRequest(http.MethodPost, e.appURL+"/auth/logout", nil)
		resp, _ := e.send(manual, req)
		if got := e.location(resp).String(); got != e.appURL+"/" {
			t.Fatalf("redirected to %s, want the home page", got)
		}
	})
}

func TestForgedSessionCookieIsRejected(t *testing.T) {
	e := newEnv(t)
	e.signIn() // there is a real session on the server to confuse it with

	for _, value := range []string{"", "guess", strings.Repeat("A", 43), "../../etc/passwd"} {
		req, _ := http.NewRequest(http.MethodGet, e.appURL+"/me", nil)
		req.AddCookie(&http.Cookie{Name: "ids_session", Value: value})
		if resp, _ := e.send(http.DefaultClient, req); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("cookie %q: status %d, want 401", value, resp.StatusCode)
		}
	}
}
