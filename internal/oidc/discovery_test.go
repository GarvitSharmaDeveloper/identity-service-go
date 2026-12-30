package oidc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
)

func TestDiscover(t *testing.T) {
	// {{issuer}} in a document is replaced with the test server's URL.
	cases := []struct {
		name       string
		status     int
		document   string
		wantErrMsg string // empty means discovery must succeed
	}{
		{
			name:   "complete document",
			status: http.StatusOK,
			document: `{"issuer":"{{issuer}}","authorization_endpoint":"{{issuer}}/authorize",
				"token_endpoint":"{{issuer}}/token","jwks_uri":"{{issuer}}/jwks","end_session_endpoint":"{{issuer}}/logout"}`,
		},
		{
			name:   "document without end_session_endpoint",
			status: http.StatusOK,
			document: `{"issuer":"{{issuer}}","authorization_endpoint":"{{issuer}}/authorize",
				"token_endpoint":"{{issuer}}/token","jwks_uri":"{{issuer}}/jwks"}`,
		},
		{
			name:   "issuer in the document differs from the configured issuer",
			status: http.StatusOK,
			document: `{"issuer":"https://someone-else.example","authorization_endpoint":"{{issuer}}/authorize",
				"token_endpoint":"{{issuer}}/token","jwks_uri":"{{issuer}}/jwks"}`,
			wantErrMsg: "issuer mismatch",
		},
		{
			name:       "missing token endpoint",
			status:     http.StatusOK,
			document:   `{"issuer":"{{issuer}}","authorization_endpoint":"{{issuer}}/authorize","jwks_uri":"{{issuer}}/jwks"}`,
			wantErrMsg: "token_endpoint missing",
		},
		{
			name:       "missing jwks_uri",
			status:     http.StatusOK,
			document:   `{"issuer":"{{issuer}}","authorization_endpoint":"{{issuer}}/authorize","token_endpoint":"{{issuer}}/token"}`,
			wantErrMsg: "jwks_uri missing",
		},
		{
			name:       "not found",
			status:     http.StatusNotFound,
			document:   `not found`,
			wantErrMsg: "404",
		},
		{
			name:       "body is not JSON",
			status:     http.StatusOK,
			document:   `<html>captive portal</html>`,
			wantErrMsg: "decode metadata",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var issuer string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/openid-configuration" {
					t.Errorf("unexpected request path %q", r.URL.Path)
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(strings.ReplaceAll(tc.document, "{{issuer}}", issuer)))
			}))
			defer srv.Close()
			issuer = srv.URL

			// A trailing slash on the configured issuer must not matter.
			meta, err := oidc.Discover(context.Background(), srv.Client(), issuer+"/")
			if tc.wantErrMsg == "" {
				if err != nil {
					t.Fatal(err)
				}
				if meta.TokenEndpoint != issuer+"/token" {
					t.Fatalf("token endpoint = %q", meta.TokenEndpoint)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErrMsg) {
				t.Fatalf("error = %v, want one containing %q", err, tc.wantErrMsg)
			}
		})
	}
}
