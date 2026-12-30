package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// RandomString returns n random bytes encoded as unpadded base64url.
// It is used for state, nonce, PKCE verifiers and session IDs.
func RandomString(n int) string {
	b := make([]byte, n)
	// crypto/rand.Read never returns an error on supported platforms;
	// it panics if the OS random source is broken.
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewPKCEVerifier returns a code verifier with 256 bits of entropy.
// 32 bytes encode to 43 characters, the minimum length RFC 7636 allows.
func NewPKCEVerifier() string {
	return RandomString(32)
}

// PKCEChallengeS256 derives the code challenge sent on the authorization
// request: BASE64URL(SHA256(verifier)), RFC 7636 section 4.2.
func PKCEChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
