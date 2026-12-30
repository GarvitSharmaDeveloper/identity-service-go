package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const testToken = "test-scim-token-0123456789abcdef"

// eachStore runs a test against every Store implementation. PostgreSQL is
// included when TEST_DATABASE_URL is set ("make test-pg" does that);
// otherwise only the in-memory store runs and the PostgreSQL half is
// reported as skipped.
func eachStore(t *testing.T, test func(t *testing.T, store Store)) {
	t.Run("memory", func(t *testing.T) {
		test(t, NewMemoryStore())
	})
	t.Run("postgres", func(t *testing.T) {
		url := os.Getenv("TEST_DATABASE_URL")
		if url == "" {
			t.Skip("TEST_DATABASE_URL not set")
		}
		store, err := NewPGStore(context.Background(), url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(store.Close)
		// Every test starts from empty tables.
		if _, err := store.pool.Exec(context.Background(),
			`TRUNCATE scim_group_members, scim_groups, scim_users`); err != nil {
			t.Fatal(err)
		}
		test(t, store)
	})
}

// client is a small SCIM client for tests.
type client struct {
	t     *testing.T
	base  string
	token string
	http  *http.Client
}

func newClient(t *testing.T, store Store) *client {
	t.Helper()
	// The handler needs the server's URL for meta.location, so take the
	// address from the listener before the server starts serving.
	srv := httptest.NewUnstartedServer(nil)
	baseURL := "http://" + srv.Listener.Addr().String()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv.Config.Handler = NewHandler(store, baseURL, testToken, log)
	srv.Start()
	t.Cleanup(srv.Close)
	return &client{t: t, base: baseURL + BasePath, token: testToken, http: srv.Client()}
}

// response is a decoded SCIM response.
type response struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

// do sends a request. body may be nil, a string of raw JSON, or any value
// to marshal. headers are key, value pairs.
func (c *client) do(method, path string, body any, headers ...string) response {
	c.t.Helper()
	var reader io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			c.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", ContentType)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}

	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	out := response{status: resp.StatusCode, header: resp.Header, raw: string(raw)}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			c.t.Fatalf("%s %s: response is not JSON: %s", method, path, raw)
		}
	}
	return out
}

// wantStatus fails the test when the status differs.
func (r response) wantStatus(t *testing.T, want int) response {
	t.Helper()
	if r.status != want {
		t.Fatalf("status = %d, want %d; body: %s", r.status, want, r.raw)
	}
	return r
}

// wantError checks the response is a well-formed SCIM error (RFC 7644
// section 3.12) with the given status and scimType.
func (r response) wantError(t *testing.T, status int, scimType string) {
	t.Helper()
	r.wantStatus(t, status)
	if ct := r.header.Get("Content-Type"); ct != ContentType {
		t.Errorf("error Content-Type = %q, want %q", ct, ContentType)
	}
	schemas, _ := r.body["schemas"].([]any)
	if len(schemas) != 1 || schemas[0] != SchemaError {
		t.Errorf("error schemas = %v, want [%s]", r.body["schemas"], SchemaError)
	}
	// The RFC makes status a string.
	if got := r.body["status"]; got != fmt.Sprint(status) {
		t.Errorf("error status = %#v, want %q", got, fmt.Sprint(status))
	}
	if got, _ := r.body["scimType"].(string); got != scimType {
		t.Errorf("scimType = %q, want %q", got, scimType)
	}
	if detail, _ := r.body["detail"].(string); detail == "" {
		t.Error("error has no detail")
	}
}

// str reads the string found by following keys into the decoded body,
// "" when absent: r.str("meta", "location").
func (r response) str(keys ...string) string {
	var current any = r.body
	for _, key := range keys {
		m, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = m[key]
	}
	s, _ := current.(string)
	return s
}

// resources returns the Resources array of a ListResponse.
func (r response) resources(t *testing.T) []map[string]any {
	t.Helper()
	list, ok := r.body["Resources"].([]any)
	if !ok {
		t.Fatalf("Resources is %#v, want a JSON array; body: %s", r.body["Resources"], r.raw)
	}
	out := make([]map[string]any, len(list))
	for i, item := range list {
		out[i] = item.(map[string]any)
	}
	return out
}

func userBody(userName string, extra ...string) map[string]any {
	body := map[string]any{"schemas": []string{SchemaUser}, "userName": userName}
	for i := 0; i+1 < len(extra); i += 2 {
		body[extra[i]] = extra[i+1]
	}
	return body
}

// createUser creates a user and returns its ID.
func (c *client) createUser(userName string, extra ...string) string {
	c.t.Helper()
	return c.do("POST", "/Users", userBody(userName, extra...)).wantStatus(c.t, http.StatusCreated).str("id")
}

func patchBody(ops string) string {
	return `{"schemas": ["` + SchemaPatchOp + `"], "Operations": ` + ops + `}`
}

func memberIDs(r response) []string {
	members, _ := r.body["members"].([]any)
	ids := make([]string, 0, len(members))
	for _, m := range members {
		ids = append(ids, m.(map[string]any)["value"].(string))
	}
	return ids
}
