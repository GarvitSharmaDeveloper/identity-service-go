package oidc

import (
	"encoding/base64"
	"testing"
)

func TestPKCEChallengeS256(t *testing.T) {
	// The worked example from RFC 7636 appendix B.
	const (
		verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		want     = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	)
	if got := PKCEChallengeS256(verifier); got != want {
		t.Fatalf("PKCEChallengeS256(%q) = %q, want %q", verifier, got, want)
	}
}

func TestNewPKCEVerifier(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		v := NewPKCEVerifier()
		// RFC 7636 section 4.1: 43 to 128 characters from the unreserved set.
		if len(v) < 43 || len(v) > 128 {
			t.Fatalf("verifier length %d is outside 43..128", len(v))
		}
		if _, err := base64.RawURLEncoding.DecodeString(v); err != nil {
			t.Fatalf("verifier %q is not unpadded base64url: %v", v, err)
		}
		if seen[v] {
			t.Fatalf("verifier %q was generated twice", v)
		}
		seen[v] = true
	}
}
