package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/config"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/mockidp"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/scim"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/web"
)

const (
	clientID     = "identity-service"
	clientSecret = "test-client-secret"
	apiAudience  = "api://identity-service"
	scimToken    = "test-scim-token-0123456789abcdef"
)

// env is the whole system under test: the service, a mock identity
// provider it trusts, and the store behind it.
type env struct {
	t       *testing.T
	idp     *mockidp.Provider
	appURL  string
	store   *scim.MemoryStore
	logs    *lockedBuffer
	idpDown atomic.Bool
}

// lockedBuffer collects log output from the server's goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, store: scim.NewMemoryStore(), logs: &lockedBuffer{}}

	// The application's address is needed to register its redirect URI
	// with the provider, so reserve it before either server starts.
	app := httptest.NewUnstartedServer(nil)
	e.appURL = "http://" + app.Listener.Addr().String()

	e.idp = mockidp.New(mockidp.Options{
		Clients: []mockidp.Client{{ID: clientID, Secret: clientSecret, RedirectURIs: []string{e.appURL + "/auth/callback"}}},
		Users: []mockidp.User{
			{Subject: "00u-alice", Username: "alice", Email: "alice@example.com", Name: "Alice Admin"},
		},
		APIAudience:     apiAudience,
		AutoApproveUser: "alice",
	})
	idpHandler := e.idp.Handler()
	idpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.idpDown.Load() {
			http.Error(w, "provider is down", http.StatusServiceUnavailable)
			return
		}
		idpHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(idpServer.Close)
	e.idp.SetIssuer(idpServer.URL)

	cfg, err := config.Load(func(key string) string {
		return map[string]string{
			"BASE_URL":           e.appURL,
			"OIDC_ISSUER":        idpServer.URL,
			"OIDC_CLIENT_ID":     clientID,
			"OIDC_CLIENT_SECRET": clientSecret,
			"API_AUDIENCE":       apiAudience,
			"SCIM_BEARER_TOKEN":  scimToken,
			// Tests rotate keys and expect the next request to see them.
			"JWKS_MIN_REFRESH_INTERVAL": "1ns",
		}[key]
	})
	if err != nil {
		t.Fatal(err)
	}
	provider, err := web.ConnectOIDC(context.Background(), cfg, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	app.Config.Handler = web.New(cfg, log, e.store, provider).Handler()
	app.Start()
	t.Cleanup(app.Close)
	return e
}

// browser returns an HTTP client that behaves like a browser: it keeps
// cookies and follows redirects.
func (e *env) browser() *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return &http.Client{Jar: jar, Timeout: 10 * time.Second}
}

// manualBrowser keeps cookies but stops at every redirect, so a test can
// look at each hop of the flow.
func (e *env) manualBrowser() *http.Client {
	b := e.browser()
	b.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return b
}

// get performs a GET and returns the response with its body read.
func (e *env) get(client *http.Client, rawURL string, headers ...string) (*http.Response, string) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	return e.send(client, req)
}

func (e *env) send(client *http.Client, req *http.Request) (*http.Response, string) {
	e.t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp, string(body)
}

// location returns the redirect target of a response.
func (e *env) location(resp *http.Response) *url.URL {
	e.t.Helper()
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		e.t.Fatalf("status %d, want a redirect", resp.StatusCode)
	}
	u, err := resp.Location()
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

// startLogin walks a manual browser from /auth/login to the point where
// the provider redirects back, and returns that callback URL unvisited.
func (e *env) startLogin(b *http.Client) *url.URL {
	e.t.Helper()
	resp, _ := e.get(b, e.appURL+"/auth/login")
	authorizeURL := e.location(resp)
	resp, _ = e.get(b, authorizeURL.String())
	callback := e.location(resp)
	if !strings.HasPrefix(callback.String(), e.appURL+"/auth/callback") {
		e.t.Fatalf("provider redirected to %s, want the application's callback", callback)
	}
	return callback
}

// signIn completes a login and returns a browser holding the session.
func (e *env) signIn() *http.Client {
	e.t.Helper()
	b := e.browser()
	resp, body := e.get(b, e.appURL+"/auth/login?return_to=/me")
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("sign-in ended with status %d: %s", resp.StatusCode, body)
	}
	return b
}

func decode(t *testing.T, body string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("response is not JSON: %s", body)
	}
	return out
}

// cookieNamed finds a Set-Cookie on a response.
func cookieNamed(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}
