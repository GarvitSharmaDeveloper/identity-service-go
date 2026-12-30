package oidc_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
)

func TestAuthCodeURL(t *testing.T) {
	client := &oidc.Client{
		Provider:    &oidc.ProviderMetadata{AuthorizationEndpoint: "https://idp.example/authorize"},
		ClientID:    "client-1",
		RedirectURL: "https://app.example/auth/callback",
		Scopes:      []string{"openid", "profile", "email"},
	}
	raw := client.AuthCodeURL("state-1", "nonce-1", "challenge-1")

	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Scheme + "://" + u.Host + u.Path; got != "https://idp.example/authorize" {
		t.Fatalf("endpoint = %q", got)
	}
	want := map[string]string{
		"response_type":         "code",
		"client_id":             "client-1",
		"redirect_uri":          "https://app.example/auth/callback",
		"scope":                 "openid profile email",
		"state":                 "state-1",
		"nonce":                 "nonce-1",
		"code_challenge":        "challenge-1",
		"code_challenge_method": "S256",
	}
	for key, value := range want {
		if got := u.Query().Get(key); got != value {
			t.Errorf("%s = %q, want %q", key, got, value)
		}
	}
}

func TestAuthCodeURLKeepsExistingQuery(t *testing.T) {
	// Some providers publish an authorization endpoint that already has a
	// query string (Entra ID B2C puts the policy name there).
	client := &oidc.Client{
		Provider: &oidc.ProviderMetadata{AuthorizationEndpoint: "https://idp.example/authorize?p=signin"},
		ClientID: "client-1",
	}
	u, err := url.Parse(client.AuthCodeURL("s", "n", "c"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("p") != "signin" || u.Query().Get("client_id") != "client-1" {
		t.Fatalf("query = %q", u.RawQuery)
	}
}

func TestExchange(t *testing.T) {
	// A secret with characters that must be escaped inside a Basic header.
	const secret = "s3cr~t+with/odd:chars"

	cases := []struct {
		name       string
		secret     string
		authMethod string
		respond    func(w http.ResponseWriter)
		check      func(t *testing.T, r *http.Request)
		wantCode   string // expected TokenError code, "" for success
		wantErr    bool
	}{
		{
			name:       "confidential client with client_secret_basic",
			secret:     secret,
			authMethod: oidc.AuthMethodBasic,
			respond: func(w http.ResponseWriter) {
				w.Write([]byte(`{"id_token":"id","access_token":"at","token_type":"Bearer"}`))
			},
			check: func(t *testing.T, r *http.Request) {
				id, pw, ok := r.BasicAuth()
				if !ok {
					t.Error("no Basic credentials sent")
					return
				}
				gotID, _ := url.QueryUnescape(id)
				gotSecret, _ := url.QueryUnescape(pw)
				if gotID != "client-1" || gotSecret != secret {
					t.Errorf("Basic credentials = %q / %q", gotID, gotSecret)
				}
				if r.PostForm.Get("client_secret") != "" {
					t.Error("secret sent in the body as well as in the header")
				}
			},
		},
		{
			name:       "confidential client with client_secret_post",
			secret:     secret,
			authMethod: oidc.AuthMethodPost,
			respond:    func(w http.ResponseWriter) { w.Write([]byte(`{"id_token":"id"}`)) },
			check: func(t *testing.T, r *http.Request) {
				if _, _, ok := r.BasicAuth(); ok {
					t.Error("Basic credentials sent for client_secret_post")
				}
				if r.PostForm.Get("client_id") != "client-1" || r.PostForm.Get("client_secret") != secret {
					t.Errorf("form credentials = %q / %q", r.PostForm.Get("client_id"), r.PostForm.Get("client_secret"))
				}
			},
		},
		{
			name:    "public client sends only its ID",
			respond: func(w http.ResponseWriter) { w.Write([]byte(`{"id_token":"id"}`)) },
			check: func(t *testing.T, r *http.Request) {
				if _, _, ok := r.BasicAuth(); ok {
					t.Error("Basic credentials sent by a public client")
				}
				if r.PostForm.Get("client_id") != "client-1" || r.PostForm.Has("client_secret") {
					t.Error("public client must send client_id and no secret")
				}
			},
		},
		{
			name: "provider rejects the code",
			respond: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"error":"invalid_grant","error_description":"code already used"}`))
			},
			wantCode: "invalid_grant",
			wantErr:  true,
		},
		{
			name: "error response that is not JSON",
			respond: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusBadGateway)
				w.Write([]byte(`<html>bad gateway</html>`))
			},
			wantErr: true,
		},
		{
			name:    "success response without an id_token",
			respond: func(w http.ResponseWriter) { w.Write([]byte(`{"access_token":"at"}`)) },
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.ParseForm()
				if got := r.PostForm.Get("grant_type"); got != "authorization_code" {
					t.Errorf("grant_type = %q", got)
				}
				if got := r.PostForm.Get("code_verifier"); got != "the-verifier" {
					t.Errorf("code_verifier = %q", got)
				}
				if got := r.PostForm.Get("code"); got != "the-code" {
					t.Errorf("code = %q", got)
				}
				if tc.check != nil {
					tc.check(t, r)
				}
				tc.respond(w)
			}))
			defer srv.Close()

			client := &oidc.Client{
				Provider:     &oidc.ProviderMetadata{TokenEndpoint: srv.URL},
				ClientID:     "client-1",
				ClientSecret: tc.secret,
				AuthMethod:   tc.authMethod,
				RedirectURL:  "https://app.example/auth/callback",
				HTTP:         srv.Client(),
			}
			tokens, err := client.Exchange(context.Background(), "the-code", "the-verifier")
			if !tc.wantErr {
				if err != nil {
					t.Fatal(err)
				}
				if tokens.IDToken != "id" {
					t.Fatalf("id_token = %q", tokens.IDToken)
				}
				return
			}
			if err == nil {
				t.Fatal("expected an error")
			}
			if tc.wantCode != "" {
				var tokenErr *oidc.TokenError
				if !errors.As(err, &tokenErr) || tokenErr.Code != tc.wantCode {
					t.Fatalf("error = %v, want TokenError with code %q", err, tc.wantCode)
				}
			}
		})
	}
}

func TestEndSessionURL(t *testing.T) {
	client := &oidc.Client{Provider: &oidc.ProviderMetadata{EndSessionEndpoint: "https://idp.example/logout"}}
	u, err := url.Parse(client.EndSessionURL("the-id-token", "https://app.example/"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("id_token_hint") != "the-id-token" || u.Query().Get("post_logout_redirect_uri") != "https://app.example/" {
		t.Fatalf("query = %q", u.RawQuery)
	}

	noLogout := &oidc.Client{Provider: &oidc.ProviderMetadata{}}
	if got := noLogout.EndSessionURL("t", "https://app.example/"); got != "" {
		t.Fatalf("EndSessionURL = %q for a provider without end_session_endpoint, want empty", got)
	}
}
