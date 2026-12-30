package oidc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/mockidp"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
)

// Run with: go test -bench=. -run='^$' ./internal/oidc/
//
// These are for profiling the verifier while working on it. The numbers in
// the README come from "make bench", which measures the running service.

func benchVerifier(b *testing.B) (*oidc.Verifier, string) {
	b.Helper()
	idp := mockidp.New(mockidp.Options{APIAudience: testAudience})
	srv := httptest.NewServer(idp.Handler())
	b.Cleanup(srv.Close)
	idp.SetIssuer(srv.URL)

	keys := oidc.NewKeySet(srv.URL+"/jwks", http.DefaultClient, oidc.KeySetOptions{})
	verifier := oidc.NewVerifier(srv.URL, testAudience, keys, oidc.VerifierOptions{})
	token := idp.AccessToken("bench-user", "directory.read")
	if _, err := verifier.Verify(context.Background(), token); err != nil {
		b.Fatal(err)
	}
	return verifier, token
}

func BenchmarkVerifyWarmCache(b *testing.B) {
	verifier, token := benchVerifier(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := verifier.Verify(ctx, token); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyWarmCacheParallel(b *testing.B) {
	verifier, token := benchVerifier(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := verifier.Verify(ctx, token); err != nil {
				b.Fatal(err)
			}
		}
	})
}
