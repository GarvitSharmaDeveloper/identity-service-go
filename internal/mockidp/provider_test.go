package mockidp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/mockidp"
)

const (
	clientID     = "web-app"
	clientSecret = "web-app-secret"
	redirectURI  = "http://app.test/auth/callback"
	verifier     = "a-code-verifier-that-is-long-enough-for-rfc-7636"
)

func challenge(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type fixture struct {
	t      *testing.T
	idp    *mockidp.Provider
	url    string
	client *http.Client
}

func start(t *testing.T) *fixture {
	t.Helper()
	idp := mockidp.New(mockidp.Options{
		Clients: []mockidp.Client{
			{ID: clientID, Secret: clientSecret, RedirectURIs: []string{redirectURI}},
			{ID: "spa", RedirectURIs: []string{redirectURI}},
		},
		Users:           []mockidp.User{{Subject: "u1", Username: "alice", Email: "alice@example.com", Name: "Alice"}},
		APIAudience:     "api://test",
		AutoApproveUser: "alice",
	})
	srv := httptest.NewServer(idp.Handler())
	t.Cleanup(srv.Close)
	idp.SetIssuer(srv.URL)

	// The tests inspect redirects instead of following them.
	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &fixture{t: t, idp: idp, url: srv.URL, client: client}
}

// authorize sends an authorization request and returns where the provider
// redirected to, or the status code when it did not redirect.
func (f *fixture) authorize(params url.Values) (*url.URL, int) {
	f.t.Helper()
	resp, err := f.client.Get(f.url + "/authorize?" + params.Encode())
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		return nil, resp.StatusCode
	}
	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		f.t.Fatal(err)
	}
	return location, resp.StatusCode
}

func authParams() url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid profile"},
		"state":                 {"state-1"},
		"nonce":                 {"nonce-1"},
		"code_challenge":        {challenge(verifier)},
		"code_challenge_method": {"S256"},
	}
}

// code runs a valid authorization request and returns the code.
func (f *fixture) code() string {
	f.t.Helper()
	location, status := f.authorize(authParams())
	if location == nil {
		f.t.Fatalf("authorize returned %d, want a redirect", status)
	}
	code := location.Query().Get("code")
	if code == "" {
		f.t.Fatalf("no code in redirect %s", location)
	}
	return code
}

// token posts to the token endpoint and decodes the JSON response.
func (f *fixture) token(form url.Values, basicID, basicSecret string) (int, map[string]any) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicID != "" {
		req.SetBasicAuth(basicID, basicSecret)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		f.t.Fatal(err)
	}
	return resp.StatusCode, body
}

func TestAuthorizeValidation(t *testing.T) {
	f := start(t)

	cases := []struct {
		name       string
		change     func(url.Values)
		wantStatus int    // when the provider must not redirect
		wantError  string // error code in the redirect
	}{
		{name: "unknown client", change: func(v url.Values) { v.Set("client_id", "nobody") }, wantStatus: http.StatusBadRequest},
		{
			// Must be an error page, never a redirect to the attacker's URI.
			name:       "unregistered redirect URI",
			change:     func(v url.Values) { v.Set("redirect_uri", "https://evil.example/cb") },
			wantStatus: http.StatusBadRequest,
		},
		{name: "implicit flow", change: func(v url.Values) { v.Set("response_type", "token") }, wantError: "unsupported_response_type"},
		{name: "no openid scope", change: func(v url.Values) { v.Set("scope", "profile") }, wantError: "invalid_scope"},
		{name: "no PKCE challenge", change: func(v url.Values) { v.Del("code_challenge") }, wantError: "invalid_request"},
		{name: "plain PKCE method", change: func(v url.Values) { v.Set("code_challenge_method", "plain") }, wantError: "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := authParams()
			tc.change(params)
			location, status := f.authorize(params)
			if tc.wantStatus != 0 {
				if location != nil || status != tc.wantStatus {
					t.Fatalf("status = %d, redirect = %v; want %d and no redirect", status, location, tc.wantStatus)
				}
				return
			}
			if location == nil {
				t.Fatalf("status = %d, want a redirect carrying error=%s", status, tc.wantError)
			}
			if got := location.Query().Get("error"); got != tc.wantError {
				t.Fatalf("error = %q, want %q", got, tc.wantError)
			}
			if got := location.Query().Get("state"); got != "state-1" {
				t.Fatalf("state = %q, want it echoed back", got)
			}
		})
	}
}

func TestTokenEndpoint(t *testing.T) {
	f := start(t)

	codeForm := func(code string) url.Values {
		return url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {redirectURI},
			"code_verifier": {verifier},
		}
	}

	cases := []struct {
		name       string
		form       func() url.Values
		basicID    string
		basicPass  string
		wantStatus int
		wantError  string
	}{
		{
			name:       "valid exchange",
			form:       func() url.Values { return codeForm(f.code()) },
			basicID:    clientID,
			basicPass:  clientSecret,
			wantStatus: http.StatusOK,
		},
		{
			name: "missing PKCE verifier",
			form: func() url.Values {
				form := codeForm(f.code())
				form.Del("code_verifier")
				return form
			},
			basicID: clientID, basicPass: clientSecret,
			wantStatus: http.StatusBadRequest, wantError: "invalid_grant",
		},
		{
			name: "wrong PKCE verifier",
			form: func() url.Values {
				form := codeForm(f.code())
				form.Set("code_verifier", "some-other-verifier-an-attacker-made-up-000000")
				return form
			},
			basicID: clientID, basicPass: clientSecret,
			wantStatus: http.StatusBadRequest, wantError: "invalid_grant",
		},
		{
			name:    "unknown code",
			form:    func() url.Values { return codeForm("not-a-real-code") },
			basicID: clientID, basicPass: clientSecret,
			wantStatus: http.StatusBadRequest, wantError: "invalid_grant",
		},
		{
			name: "redirect URI differs from the authorization request",
			form: func() url.Values {
				form := codeForm(f.code())
				form.Set("redirect_uri", "http://app.test/other")
				return form
			},
			basicID: clientID, basicPass: clientSecret,
			wantStatus: http.StatusBadRequest, wantError: "invalid_grant",
		},
		{
			name:    "wrong client secret",
			form:    func() url.Values { return codeForm(f.code()) },
			basicID: clientID, basicPass: "wrong",
			wantStatus: http.StatusUnauthorized, wantError: "invalid_client",
		},
		{
			name: "code redeemed by a different client",
			form: func() url.Values {
				form := codeForm(f.code())
				form.Set("client_id", "spa") // public client, no secret
				return form
			},
			wantStatus: http.StatusBadRequest, wantError: "invalid_grant",
		},
		{
			name:    "unsupported grant",
			form:    func() url.Values { return url.Values{"grant_type": {"password"}} },
			basicID: clientID, basicPass: clientSecret,
			wantStatus: http.StatusBadRequest, wantError: "unsupported_grant_type",
		},
		{
			name: "client credentials",
			form: func() url.Values {
				return url.Values{"grant_type": {"client_credentials"}, "scope": {"directory.read"}}
			},
			basicID: clientID, basicPass: clientSecret,
			wantStatus: http.StatusOK,
		},
		{
			name: "client credentials from a public client",
			form: func() url.Values {
				return url.Values{"grant_type": {"client_credentials"}, "client_id": {"spa"}}
			},
			wantStatus: http.StatusBadRequest, wantError: "unauthorized_client",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body := f.token(tc.form(), tc.basicID, tc.basicPass)
			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %v)", status, tc.wantStatus, body)
			}
			if tc.wantError != "" {
				if body["error"] != tc.wantError {
					t.Fatalf("error = %v, want %q", body["error"], tc.wantError)
				}
				return
			}
			if body["access_token"] == nil || body["token_type"] != "Bearer" {
				t.Fatalf("unexpected success body %v", body)
			}
		})
	}
}

func TestAuthorizationCodeIsSingleUse(t *testing.T) {
	f := start(t)
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {f.code()},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}

	if status, body := f.token(form, clientID, clientSecret); status != http.StatusOK {
		t.Fatalf("first redemption: status %d, body %v", status, body)
	}
	status, body := f.token(form, clientID, clientSecret)
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("second redemption: status %d, body %v; want 400 invalid_grant", status, body)
	}
}

func TestSignInPageListsUsers(t *testing.T) {
	idp := mockidp.New(mockidp.Options{
		Clients: []mockidp.Client{{ID: clientID, Secret: clientSecret, RedirectURIs: []string{redirectURI}}},
		Users:   []mockidp.User{{Subject: "u1", Username: "alice", Email: "alice@example.com", Name: "Alice"}},
	})
	srv := httptest.NewServer(idp.Handler())
	defer srv.Close()
	idp.SetIssuer(srv.URL)
	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	// Without AutoApproveUser the GET shows a page.
	resp, err := client.Get(srv.URL + "/authorize?" + authParams().Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("status %d, content type %q; want an HTML page", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	// Submitting the page's form signs the chosen user in.
	form := authParams()
	form.Set("username", "alice")
	resp, err = client.PostForm(srv.URL+"/authorize", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	location, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || location.Query().Get("code") == "" {
		t.Fatalf("status %d, location %q; want a redirect with a code", resp.StatusCode, resp.Header.Get("Location"))
	}
}
