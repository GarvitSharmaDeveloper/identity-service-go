package web_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/config"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/scim"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/web"
)

// apiClaims returns access token claims the API accepts.
func apiClaims(e *env, scope string) jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss":   e.idp.Issuer(),
		"sub":   "reporting-job",
		"aud":   apiAudience,
		"iat":   now.Unix(),
		"exp":   now.Add(10 * time.Minute).Unix(),
		"scope": scope,
	}
}

// call sends a GET with the given Authorization header value.
func (e *env) call(path, authorization string) (*http.Response, map[string]any) {
	e.t.Helper()
	var headers []string
	if authorization != "" {
		headers = []string{"Authorization", authorization}
	}
	resp, body := e.get(http.DefaultClient, e.appURL+path, headers...)
	return resp, decode(e.t, body)
}

func TestBearerMiddlewareRejects(t *testing.T) {
	e := newEnv(t)

	with := func(key string, value any) jwt.MapClaims {
		claims := apiClaims(e, "directory.read")
		if value == nil {
			delete(claims, key)
		} else {
			claims[key] = value
		}
		return claims
	}
	valid := e.idp.Sign(apiClaims(e, "directory.read"))
	parts := strings.Split(valid, ".")

	encode := func(v any) string {
		raw, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	var header map[string]any
	rawHeader, _ := base64.RawURLEncoding.DecodeString(parts[0])
	json.Unmarshal(rawHeader, &header)

	cases := []struct {
		name          string
		authorization string
		wantStatus    int
		wantError     string
		// wantChallenge is a fragment the WWW-Authenticate header must contain.
		wantChallenge string
	}{
		{"no Authorization header", "", 401, "invalid_request", `Bearer realm="api"`},
		{"Basic credentials", "Basic dXNlcjpwYXNz", 401, "invalid_request", `Bearer realm="api"`},
		{"Bearer with nothing after it", "Bearer ", 401, "invalid_request", `Bearer realm="api"`},
		{"not a JWT", "Bearer not-a-jwt", 401, "invalid_token", `error="invalid_token"`},
		{"expired token", "Bearer " + e.idp.Sign(with("exp", time.Now().Add(-10*time.Minute).Unix())), 401, "invalid_token", "expired"},
		{"token without an expiry", "Bearer " + e.idp.Sign(with("exp", nil)), 401, "invalid_token", `error="invalid_token"`},
		{"wrong audience", "Bearer " + e.idp.Sign(with("aud", "api://another-api")), 401, "invalid_token", "not issued for this API"},
		{
			// An ID token names the client, not the API, as its audience.
			name:          "ID token used as an access token",
			authorization: "Bearer " + e.idp.Sign(with("aud", clientID)),
			wantStatus:    401, wantError: "invalid_token", wantChallenge: "not issued for this API",
		},
		{"wrong issuer", "Bearer " + e.idp.Sign(with("iss", "https://evil.example")), 401, "invalid_token", "trusted provider"},
		{
			name: "payload edited to add a scope, signature kept",
			authorization: "Bearer " + parts[0] + "." +
				encode(apiClaims(e, "directory.read directory.write")) + "." + parts[2],
			wantStatus: 401, wantError: "invalid_token", wantChallenge: `error="invalid_token"`,
		},
		{
			name:          "signature stripped",
			authorization: "Bearer " + parts[0] + "." + parts[1] + ".",
			wantStatus:    401, wantError: "invalid_token", wantChallenge: `error="invalid_token"`,
		},
		{
			name: "alg none",
			authorization: "Bearer " + encode(map[string]any{"alg": "none", "typ": "JWT", "kid": header["kid"]}) + "." +
				encode(apiClaims(e, "directory.read")) + ".",
			wantStatus: 401, wantError: "invalid_token", wantChallenge: `error="invalid_token"`,
		},
		{
			name: "HS256 token signed with a guessable secret",
			authorization: "Bearer " + func() string {
				token := jwt.NewWithClaims(jwt.SigningMethodHS256, apiClaims(e, "directory.read"))
				token.Header["kid"] = header["kid"]
				signed, _ := token.SignedString([]byte("secret"))
				return signed
			}(),
			wantStatus: 401, wantError: "invalid_token", wantChallenge: `error="invalid_token"`,
		},
		{"valid token without the required scope", "Bearer " + e.idp.Sign(apiClaims(e, "profile email")), 403, "insufficient_scope", `scope="directory.read"`},
		{"valid token with no scope at all", "Bearer " + e.idp.Sign(with("scope", nil)), 403, "insufficient_scope", `error="insufficient_scope"`},
		{"scope that only contains the required one as a substring", "Bearer " + e.idp.Sign(apiClaims(e, "directory.readwrite")), 403, "insufficient_scope", `error="insufficient_scope"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := e.call("/api/v1/directory/users", tc.authorization)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body: %v", resp.StatusCode, tc.wantStatus, body)
			}
			if body["error"] != tc.wantError {
				t.Errorf("error = %v, want %q", body["error"], tc.wantError)
			}
			challenge := resp.Header.Get("WWW-Authenticate")
			if !strings.Contains(challenge, tc.wantChallenge) {
				t.Errorf("WWW-Authenticate = %q, want it to contain %q", challenge, tc.wantChallenge)
			}
			if _, leaked := body["users"]; leaked {
				t.Fatal("directory data returned alongside an error")
			}
		})
	}
}

func TestBearerMiddlewareAccepts(t *testing.T) {
	e := newEnv(t)
	created := scim.NewID()
	now := time.Now().UTC()
	err := e.store.CreateUser(context.Background(), &scim.User{
		Schemas:     []string{scim.SchemaUser},
		ID:          created,
		UserName:    "carol@example.com",
		DisplayName: "Carol",
		Active:      true,
		Emails: []scim.MultiValue{
			{Value: "carol@home.example", Type: "home"},
			{Value: "carol@example.com", Type: "work", Primary: true},
		},
		Meta: &scim.Meta{ResourceType: "User", Created: now, LastModified: now},
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		claims jwt.MapClaims
	}{
		{"RFC 9068 scope string", apiClaims(e, "profile directory.read")},
		{"Entra ID scp string", func() jwt.MapClaims {
			c := apiClaims(e, "")
			delete(c, "scope")
			c["scp"] = "directory.read"
			return c
		}()},
		{"Okta scp array", func() jwt.MapClaims {
			c := apiClaims(e, "")
			delete(c, "scope")
			c["scp"] = []string{"openid", "directory.read"}
			return c
		}()},
		{"Entra ID application permission in roles (client credentials)", func() jwt.MapClaims {
			c := apiClaims(e, "")
			delete(c, "scope")
			c["roles"] = []string{"directory.read"}
			return c
		}()},
		{"audience list that includes this API", func() jwt.MapClaims {
			c := apiClaims(e, "directory.read")
			c["aud"] = []string{"api://another-api", apiAudience}
			return c
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := e.call("/api/v1/directory/users", "Bearer "+e.idp.Sign(tc.claims))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d; body: %v", resp.StatusCode, body)
			}
			users := body["users"].([]any)
			if body["total"] != float64(1) || len(users) != 1 {
				t.Fatalf("body = %v, want the one provisioned user", body)
			}
			user := users[0].(map[string]any)
			if user["userName"] != "carol@example.com" || user["email"] != "carol@example.com" || user["id"] != created {
				t.Errorf("user = %v, want carol with her primary email", user)
			}
		})
	}

	token := "Bearer " + e.idp.Sign(apiClaims(e, "directory.read"))

	t.Run("single user", func(t *testing.T) {
		resp, body := e.call("/api/v1/directory/users/"+created, token)
		if resp.StatusCode != http.StatusOK || body["displayName"] != "Carol" {
			t.Fatalf("status %d, body %v", resp.StatusCode, body)
		}
		resp, _ = e.call("/api/v1/directory/users/no-such-id", token)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("unknown user: status %d, want 404", resp.StatusCode)
		}
	})

	t.Run("paging parameters are validated", func(t *testing.T) {
		for _, query := range []string{"?limit=0", "?limit=1000", "?limit=x", "?offset=-1", "?offset=x"} {
			if resp, _ := e.call("/api/v1/directory/users"+query, token); resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: status %d, want 400", query, resp.StatusCode)
			}
		}
		resp, body := e.call("/api/v1/directory/users?limit=1&offset=1", token)
		if resp.StatusCode != http.StatusOK || len(body["users"].([]any)) != 0 || body["total"] != float64(1) {
			t.Errorf("offset past the end: status %d, body %v", resp.StatusCode, body)
		}
	})

	t.Run("whoami needs a valid token but no particular scope", func(t *testing.T) {
		resp, body := e.call("/api/v1/whoami", "Bearer "+e.idp.Sign(apiClaims(e, "profile")))
		if resp.StatusCode != http.StatusOK || body["sub"] != "reporting-job" || body["issuer"] != e.idp.Issuer() {
			t.Fatalf("status %d, body %v", resp.StatusCode, body)
		}
		if scopes := body["scopes"].([]any); len(scopes) != 1 || scopes[0] != "profile" {
			t.Errorf("scopes = %v", body["scopes"])
		}
	})

	// A session cookie is for the browser routes; it is not an API credential.
	t.Run("session cookie does not open the API", func(t *testing.T) {
		b := e.signIn()
		resp, _ := e.get(b, e.appURL+"/api/v1/whoami")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
	})
}

// A machine client gets a token from the provider and calls the API with it.
func TestClientCredentialsTokenAgainstAPI(t *testing.T) {
	e := newEnv(t)

	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"directory.read"}}
	req, _ := http.NewRequest(http.MethodPost, e.idp.Issuer()+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, clientSecret)
	resp, body := e.send(http.DefaultClient, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token request: %d %s", resp.StatusCode, body)
	}
	accessToken := decode(t, body)["access_token"].(string)

	resp, directory := e.call("/api/v1/directory/users", "Bearer "+accessToken)
	if resp.StatusCode != http.StatusOK || directory["total"] != float64(0) {
		t.Fatalf("API call: %d %v", resp.StatusCode, directory)
	}
}

func TestAPIFollowsKeyRotation(t *testing.T) {
	e := newEnv(t)
	path := "/api/v1/whoami"

	before := "Bearer " + e.idp.Sign(apiClaims(e, "profile"))
	if resp, _ := e.call(path, before); resp.StatusCode != http.StatusOK {
		t.Fatalf("before rotation: status %d", resp.StatusCode)
	}

	e.idp.RotateKey()
	after := "Bearer " + e.idp.Sign(apiClaims(e, "profile"))

	// No restart, no configuration change: the unknown key ID makes the
	// service fetch the JWKS again.
	if resp, _ := e.call(path, after); resp.StatusCode != http.StatusOK {
		t.Fatalf("token signed with the new key: status %d", resp.StatusCode)
	}
	if resp, _ := e.call(path, before); resp.StatusCode != http.StatusOK {
		t.Fatalf("token signed with the previous key: status %d", resp.StatusCode)
	}

	// The provider rotates again and withdraws every older key. The cache
	// is replaced on the next refresh, which the newest token's unknown
	// key ID triggers; from then on the withdrawn keys are not trusted.
	e.idp.RotateKey()
	e.idp.RetireOldKeys()
	newest := "Bearer " + e.idp.Sign(apiClaims(e, "profile"))
	if resp, _ := e.call(path, newest); resp.StatusCode != http.StatusOK {
		t.Fatalf("token signed with the newest key: status %d", resp.StatusCode)
	}
	if resp, _ := e.call(path, before); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token signed with a withdrawn key: status %d, want 401", resp.StatusCode)
	}
}

func TestAPIAnswers503WhenKeysCannotBeFetched(t *testing.T) {
	e := newEnv(t)
	token := "Bearer " + e.idp.Sign(apiClaims(e, "profile"))

	// The key cache is still empty: discovery ran, but no token has been
	// verified yet.
	e.idpDown.Store(true)
	resp, body := e.call("/api/v1/whoami", token)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (the token may be fine; we could not check); body: %v", resp.StatusCode, body)
	}

	e.idpDown.Store(false)
	if resp, _ := e.call("/api/v1/whoami", token); resp.StatusCode != http.StatusOK {
		t.Fatalf("after the provider recovered: status %d", resp.StatusCode)
	}

	// With the key cached, a later outage does not take the API down.
	e.idpDown.Store(true)
	if resp, _ := e.call("/api/v1/whoami", token); resp.StatusCode != http.StatusOK {
		t.Fatalf("cached key during an outage: status %d", resp.StatusCode)
	}
}

func TestOperationalEndpointsAndHeaders(t *testing.T) {
	e := newEnv(t)

	for _, path := range []string{"/healthz", "/readyz"} {
		resp, _ := e.get(http.DefaultClient, e.appURL+path)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: status %d", path, resp.StatusCode)
		}
	}

	resp, _ := e.get(http.DefaultClient, e.appURL+"/")
	for header, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Cache-Control":          "no-store",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if resp.Header.Get("X-Request-Id") == "" {
		t.Error("no X-Request-Id on the response")
	}

	// The access log is structured and carries the same request ID.
	if logs := e.logs.String(); !strings.Contains(logs, `"request_id":"`+resp.Header.Get("X-Request-Id")+`"`) ||
		!strings.Contains(logs, `"path":"/"`) || !strings.Contains(logs, `"status":200`) {
		t.Errorf("access log line for the request not found in: %s", logs)
	}
}

// The SCIM API is mounted in the same server and works without OIDC.
func TestSCIMOnlyMode(t *testing.T) {
	cfg, err := config.Load(func(key string) string {
		return map[string]string{"SCIM_BEARER_TOKEN": scimToken}[key]
	})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewServer(web.New(cfg, log, scim.NewMemoryStore(), nil).Handler())
	defer srv.Close()

	do := func(method, path, body string) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+scimToken)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}

	if resp := do("POST", "/scim/v2/Users", `{"schemas":["`+scim.SchemaUser+`"],"userName":"dave@example.com"}`); resp.StatusCode != http.StatusCreated {
		t.Fatalf("SCIM create: status %d", resp.StatusCode)
	}
	if resp := do("GET", "/scim/v2/Users", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("SCIM list: status %d", resp.StatusCode)
	}
	// Without a provider the login and API routes do not exist.
	for _, path := range []string{"/auth/login", "/me", "/api/v1/whoami"} {
		if resp := do("GET", path, ""); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404 when OIDC is not configured", path, resp.StatusCode)
		}
	}
}
