package oidc_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/mockidp"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
)

// fakeClock is a clock tests move by hand.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Now()} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// jwksFixture serves a mock provider's JWKS through a wrapper that can be
// told to fail, so outages can be simulated.
type jwksFixture struct {
	idp   *mockidp.Provider
	clock *fakeClock
	keys  *oidc.KeySet
	down  atomic.Bool
}

func newJWKSFixture(t *testing.T) *jwksFixture {
	t.Helper()
	f := &jwksFixture{idp: mockidp.New(mockidp.Options{APIAudience: testAudience}), clock: newFakeClock()}
	inner := f.idp.Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			http.Error(w, "provider is down", http.StatusServiceUnavailable)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	f.idp.SetIssuer(srv.URL)
	f.keys = oidc.NewKeySet(srv.URL+"/jwks", srv.Client(), oidc.KeySetOptions{
		TTL:                time.Hour,
		MinRefreshInterval: 10 * time.Second,
		Now:                f.clock.Now,
	})
	return f
}

// kid returns the key ID the provider currently signs with.
func (f *jwksFixture) kid(t *testing.T) string {
	t.Helper()
	parsed, _, err := jwt.NewParser().ParseUnverified(f.idp.Sign(jwt.MapClaims{}), jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Header["kid"].(string)
}

func TestKeySetCachesKeys(t *testing.T) {
	f := newJWKSFixture(t)
	kid := f.kid(t)

	for i := 0; i < 1000; i++ {
		if _, err := f.keys.Key(context.Background(), kid); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.keys.Fetches(); got != 1 {
		t.Fatalf("1000 lookups caused %d JWKS fetches, want 1", got)
	}
}

func TestKeySetPicksUpRotatedKey(t *testing.T) {
	f := newJWKSFixture(t)
	oldKid := f.kid(t)
	if _, err := f.keys.Key(context.Background(), oldKid); err != nil {
		t.Fatal(err)
	}

	f.idp.RotateKey()
	newKid := f.kid(t)
	f.clock.Advance(11 * time.Second) // past MinRefreshInterval

	if _, err := f.keys.Key(context.Background(), newKid); err != nil {
		t.Fatalf("new key not found after rotation: %v", err)
	}
	// The provider still publishes the previous key, so tokens signed just
	// before the rotation keep verifying.
	if _, err := f.keys.Key(context.Background(), oldKid); err != nil {
		t.Fatalf("previous key dropped too early: %v", err)
	}
	if got := f.keys.Fetches(); got != 2 {
		t.Fatalf("fetches = %d, want 2 (initial load and one refresh)", got)
	}
}

func TestKeySetDropsRetiredKey(t *testing.T) {
	f := newJWKSFixture(t)
	oldKid := f.kid(t)
	if _, err := f.keys.Key(context.Background(), oldKid); err != nil {
		t.Fatal(err)
	}

	f.idp.RotateKey()
	f.idp.RetireOldKeys()
	f.clock.Advance(2 * time.Hour) // past the TTL, forcing a refresh

	if _, err := f.keys.Key(context.Background(), oldKid); !errors.Is(err, oidc.ErrUnknownKey) {
		t.Fatalf("retired key lookup: error = %v, want ErrUnknownKey", err)
	}
}

func TestKeySetLimitsRefetchesForUnknownKeyIDs(t *testing.T) {
	f := newJWKSFixture(t)
	if _, err := f.keys.Key(context.Background(), f.kid(t)); err != nil {
		t.Fatal(err)
	}

	// A burst of tokens with invented key IDs must not become a burst of
	// calls to the provider.
	for i := 0; i < 500; i++ {
		_, err := f.keys.Key(context.Background(), fmt.Sprintf("made-up-%d", i))
		if !errors.Is(err, oidc.ErrUnknownKey) {
			t.Fatalf("lookup %d: error = %v, want ErrUnknownKey", i, err)
		}
	}
	if got := f.keys.Fetches(); got != 1 {
		t.Fatalf("fetches = %d, want 1: unknown key IDs inside the refresh interval must not refetch", got)
	}

	f.clock.Advance(11 * time.Second)
	f.keys.Key(context.Background(), "made-up-again")
	if got := f.keys.Fetches(); got != 2 {
		t.Fatalf("fetches = %d, want 2 after the refresh interval passed", got)
	}
}

func TestKeySetServesStaleKeysWhenProviderIsDown(t *testing.T) {
	f := newJWKSFixture(t)
	kid := f.kid(t)
	if _, err := f.keys.Key(context.Background(), kid); err != nil {
		t.Fatal(err)
	}

	f.down.Store(true)
	f.clock.Advance(2 * time.Hour) // cache is now past its TTL

	if _, err := f.keys.Key(context.Background(), kid); err != nil {
		t.Fatalf("cached key not served during a provider outage: %v", err)
	}
	// An unknown key cannot be served from a stale cache.
	f.clock.Advance(11 * time.Second)
	if _, err := f.keys.Key(context.Background(), "unknown"); !errors.Is(err, oidc.ErrKeysUnavailable) {
		t.Fatalf("unknown key during outage: error = %v, want ErrKeysUnavailable", err)
	}

	f.down.Store(false)
	f.clock.Advance(11 * time.Second)
	if _, err := f.keys.Key(context.Background(), kid); err != nil {
		t.Fatalf("lookup after recovery: %v", err)
	}
}

func TestKeySetColdStartWithProviderDown(t *testing.T) {
	f := newJWKSFixture(t)
	kid := f.kid(t)
	f.down.Store(true)

	if _, err := f.keys.Key(context.Background(), kid); !errors.Is(err, oidc.ErrKeysUnavailable) {
		t.Fatalf("error = %v, want ErrKeysUnavailable", err)
	}
}

func TestKeySetConcurrentLookupsDuringRotation(t *testing.T) {
	f := newJWKSFixture(t)
	if _, err := f.keys.Key(context.Background(), f.kid(t)); err != nil {
		t.Fatal(err)
	}
	f.idp.RotateKey()
	newKid := f.kid(t)
	f.clock.Advance(11 * time.Second)

	// 64 goroutines discover the new key ID at the same instant.
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if _, err := f.keys.Key(context.Background(), newKid); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent lookup failed: %v", err)
	}
	if got := f.keys.Fetches(); got != 2 {
		t.Fatalf("fetches = %d, want 2: concurrent misses must share one refresh", got)
	}
}

func TestKeySetIgnoresUnusableKeys(t *testing.T) {
	cases := []struct {
		name    string
		jwks    string
		kid     string
		wantErr error
	}{
		{
			name:    "encryption key is not a signing key",
			jwks:    `{"keys":[{"kty":"RSA","use":"enc","kid":"enc-1","n":"AQAB","e":"AQAB"}]}`,
			kid:     "enc-1",
			wantErr: oidc.ErrKeysUnavailable,
		},
		{
			name:    "elliptic curve key",
			jwks:    `{"keys":[{"kty":"EC","use":"sig","kid":"ec-1","crv":"P-256","x":"AA","y":"AA"}]}`,
			kid:     "ec-1",
			wantErr: oidc.ErrKeysUnavailable,
		},
		{
			name:    "RSA key far too short",
			jwks:    `{"keys":[{"kty":"RSA","use":"sig","kid":"weak","n":"AQAB","e":"AQAB"}]}`,
			kid:     "weak",
			wantErr: oidc.ErrKeysUnavailable,
		},
		{
			name:    "not JSON",
			jwks:    `<html>login page</html>`,
			kid:     "any",
			wantErr: oidc.ErrKeysUnavailable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Write([]byte(tc.jwks))
			}))
			defer srv.Close()
			keys := oidc.NewKeySet(srv.URL, srv.Client(), oidc.KeySetOptions{})
			if _, err := keys.Key(context.Background(), tc.kid); !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestVerifierAcceptsTokenSignedAfterRotation(t *testing.T) {
	f := newJWKSFixture(t)
	verifier := oidc.NewVerifier(f.idp.Issuer(), testAudience, f.keys, oidc.VerifierOptions{})

	before := f.idp.AccessToken("user-1", "directory.read")
	if _, err := verifier.Verify(context.Background(), before); err != nil {
		t.Fatal(err)
	}

	f.idp.RotateKey()
	f.clock.Advance(11 * time.Second)
	after := f.idp.AccessToken("user-1", "directory.read")

	if _, err := verifier.Verify(context.Background(), after); err != nil {
		t.Fatalf("token signed with the rotated key rejected: %v", err)
	}
	if _, err := verifier.Verify(context.Background(), before); err != nil {
		t.Fatalf("token signed with the previous key rejected: %v", err)
	}
}
