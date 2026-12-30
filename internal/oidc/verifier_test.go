package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/mockidp"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
)

const (
	testClientID = "test-client"
	testAudience = "api://test"
)

// startIDP runs a mock provider for the duration of a test.
func startIDP(t *testing.T) *mockidp.Provider {
	t.Helper()
	idp := mockidp.New(mockidp.Options{APIAudience: testAudience})
	srv := httptest.NewServer(idp.Handler())
	t.Cleanup(srv.Close)
	idp.SetIssuer(srv.URL)
	return idp
}

func newKeySet(idp *mockidp.Provider) *oidc.KeySet {
	return oidc.NewKeySet(idp.Issuer()+"/jwks", http.DefaultClient, oidc.KeySetOptions{})
}

// validClaims returns claims the verifier accepts; cases change one thing.
func validClaims(idp *mockidp.Provider) jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss":   idp.Issuer(),
		"sub":   "user-1",
		"aud":   testAudience,
		"iat":   now.Unix(),
		"exp":   now.Add(10 * time.Minute).Unix(),
		"scope": "directory.read",
	}
}

// unsignedToken builds a JWT by hand so the header can say anything.
func unsignedToken(t *testing.T, header map[string]any, claims jwt.MapClaims, signature string) string {
	t.Helper()
	encode := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	return encode(header) + "." + encode(claims) + "." + signature
}

func TestVerifyRejectsBadTokens(t *testing.T) {
	idp := startIDP(t)
	verifier := oidc.NewVerifier(idp.Issuer(), testAudience, newKeySet(idp), oidc.VerifierOptions{ClockSkew: 30 * time.Second})

	attackerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// kidOf reads the key ID the provider is currently signing with.
	kidOf := func(token string) string {
		parsed, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
		if err != nil {
			t.Fatal(err)
		}
		return parsed.Header["kid"].(string)
	}
	currentKid := kidOf(idp.Sign(validClaims(idp)))

	// with returns valid claims with one claim changed or, for a nil
	// value, removed.
	with := func(key string, value any) jwt.MapClaims {
		claims := validClaims(idp)
		if value == nil {
			delete(claims, key)
		} else {
			claims[key] = value
		}
		return claims
	}
	past := func(d time.Duration) int64 { return time.Now().Add(-d).Unix() }

	cases := []struct {
		name  string
		token func() string
		want  error // nil means the token must be accepted
	}{
		{
			name:  "valid token",
			token: func() string { return idp.Sign(validClaims(idp)) },
		},
		{
			name:  "expired",
			token: func() string { return idp.Sign(with("exp", past(5*time.Minute))) },
			want:  oidc.ErrExpired,
		},
		{
			name:  "expired but inside the clock skew allowance",
			token: func() string { return idp.Sign(with("exp", past(10*time.Second))) },
		},
		{
			name:  "no exp claim",
			token: func() string { return idp.Sign(with("exp", nil)) },
			want:  oidc.ErrMalformed,
		},
		{
			name:  "not valid yet",
			token: func() string { return idp.Sign(with("nbf", time.Now().Add(5*time.Minute).Unix())) },
			want:  oidc.ErrNotYetValid,
		},
		{
			name:  "wrong audience",
			token: func() string { return idp.Sign(with("aud", "api://some-other-api")) },
			want:  oidc.ErrWrongAudience,
		},
		{
			name:  "audience list that does not include this API",
			token: func() string { return idp.Sign(with("aud", []string{"a", "b"})) },
			want:  oidc.ErrWrongAudience,
		},
		{
			name:  "audience list that includes this API",
			token: func() string { return idp.Sign(with("aud", []string{"a", testAudience})) },
		},
		{
			name:  "wrong issuer",
			token: func() string { return idp.Sign(with("iss", "https://evil.example")) },
			want:  oidc.ErrWrongIssuer,
		},
		{
			name:  "no sub claim",
			token: func() string { return idp.Sign(with("sub", nil)) },
			want:  oidc.ErrMalformed,
		},
		{
			name: "payload changed after signing",
			token: func() string {
				parts := strings.Split(idp.Sign(validClaims(idp)), ".")
				forged := with("scope", "directory.read directory.write admin")
				raw, _ := json.Marshal(forged)
				parts[1] = base64.RawURLEncoding.EncodeToString(raw)
				return strings.Join(parts, ".")
			},
			want: oidc.ErrBadSignature,
		},
		{
			name: "signature bytes changed",
			token: func() string {
				parts := strings.Split(idp.Sign(validClaims(idp)), ".")
				sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
				sig[len(sig)/2] ^= 0x01
				parts[2] = base64.RawURLEncoding.EncodeToString(sig)
				return strings.Join(parts, ".")
			},
			want: oidc.ErrBadSignature,
		},
		{
			name: "signature removed",
			token: func() string {
				parts := strings.Split(idp.Sign(validClaims(idp)), ".")
				return parts[0] + "." + parts[1] + "."
			},
			want: oidc.ErrBadSignature,
		},
		{
			name: "alg none",
			token: func() string {
				return unsignedToken(t, map[string]any{"alg": "none", "typ": "JWT", "kid": currentKid}, validClaims(idp), "")
			},
			want: oidc.ErrUnsupportedAlg,
		},
		{
			// Key confusion: sign with HMAC using the provider's public key
			// as the secret, hoping the verifier feeds that key to HMAC.
			name: "HS256 signed with the public key",
			token: func() string {
				key, err := newKeySet(idp).Key(context.Background(), currentKid)
				if err != nil {
					t.Fatal(err)
				}
				secret := x509.MarshalPKCS1PublicKey(key)
				token := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims(idp))
				token.Header["kid"] = currentKid
				signed, err := token.SignedString(secret)
				if err != nil {
					t.Fatal(err)
				}
				return signed
			},
			want: oidc.ErrUnsupportedAlg,
		},
		{
			name: "signed by a key the provider does not publish",
			token: func() string {
				token := jwt.NewWithClaims(jwt.SigningMethodRS256, validClaims(idp))
				token.Header["kid"] = "attacker-key"
				signed, _ := token.SignedString(attackerKey)
				return signed
			},
			want: oidc.ErrUnknownKey,
		},
		{
			name: "attacker key that claims the provider's kid",
			token: func() string {
				token := jwt.NewWithClaims(jwt.SigningMethodRS256, validClaims(idp))
				token.Header["kid"] = currentKid
				signed, _ := token.SignedString(attackerKey)
				return signed
			},
			want: oidc.ErrBadSignature,
		},
		{
			name: "no kid header",
			token: func() string {
				token := jwt.NewWithClaims(jwt.SigningMethodRS256, validClaims(idp))
				signed, _ := token.SignedString(attackerKey)
				return signed
			},
			want: oidc.ErrUnknownKey,
		},
		{
			name:  "not a JWT",
			token: func() string { return "certainly-not-a-jwt" },
			want:  oidc.ErrMalformed,
		},
		{
			name:  "empty string",
			token: func() string { return "" },
			want:  oidc.ErrMalformed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := verifier.Verify(context.Background(), tc.token())
			if tc.want == nil {
				if err != nil {
					t.Fatalf("token rejected: %v", err)
				}
				if claims.Subject != "user-1" {
					t.Fatalf("sub = %q, want user-1", claims.Subject)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if claims != nil {
				t.Fatal("claims returned alongside an error")
			}
		})
	}
}

func TestVerifyIDToken(t *testing.T) {
	idp := startIDP(t)
	verifier := oidc.NewVerifier(idp.Issuer(), testClientID, newKeySet(idp), oidc.VerifierOptions{})

	idToken := func(change func(jwt.MapClaims)) string {
		claims := validClaims(idp)
		claims["aud"] = testClientID
		claims["nonce"] = "nonce-from-this-login"
		if change != nil {
			change(claims)
		}
		return idp.Sign(claims)
	}

	cases := []struct {
		name   string
		token  string
		nonce  string
		want   error
		wantOK bool
	}{
		{name: "matching nonce", token: idToken(nil), nonce: "nonce-from-this-login", wantOK: true},
		{name: "nonce from another login", token: idToken(nil), nonce: "a-different-nonce", want: oidc.ErrNonceMismatch},
		{
			name:  "token without a nonce",
			token: idToken(func(c jwt.MapClaims) { delete(c, "nonce") }),
			nonce: "nonce-from-this-login",
			want:  oidc.ErrNonceMismatch,
		},
		{
			// An empty expected nonce must never match an empty claim.
			name:  "empty expected nonce",
			token: idToken(func(c jwt.MapClaims) { delete(c, "nonce") }),
			nonce: "",
			want:  oidc.ErrNonceMismatch,
		},
		{
			name: "several audiences, azp names this client",
			token: idToken(func(c jwt.MapClaims) {
				c["aud"] = []string{testClientID, "another-client"}
				c["azp"] = testClientID
			}),
			nonce:  "nonce-from-this-login",
			wantOK: true,
		},
		{
			name: "several audiences, azp names another client",
			token: idToken(func(c jwt.MapClaims) {
				c["aud"] = []string{testClientID, "another-client"}
				c["azp"] = "another-client"
			}),
			nonce: "nonce-from-this-login",
			want:  oidc.ErrWrongAudience,
		},
		{
			// An access token for the API is not an ID token for this client.
			name:  "access token presented as ID token",
			token: idp.AccessToken("user-1", "openid"),
			nonce: "nonce-from-this-login",
			want:  oidc.ErrWrongAudience,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifier.VerifyIDToken(context.Background(), tc.token, testClientID, tc.nonce)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("ID token rejected: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestScopeClaimShapes(t *testing.T) {
	idp := startIDP(t)
	verifier := oidc.NewVerifier(idp.Issuer(), testAudience, newKeySet(idp), oidc.VerifierOptions{})

	cases := []struct {
		name      string
		claimName string
		claim     any
		want      []string
		wantErr   bool
	}{
		{name: "RFC 9068 scope string", claimName: "scope", claim: "directory.read profile", want: []string{"directory.read", "profile"}},
		{name: "Entra ID scp string", claimName: "scp", claim: "directory.read profile", want: []string{"directory.read", "profile"}},
		{name: "Okta scp array", claimName: "scp", claim: []string{"directory.read", "profile"}, want: []string{"directory.read", "profile"}},
		{name: "Entra ID application permissions in roles", claimName: "roles", claim: []string{"directory.read"}, want: []string{"directory.read"}},
		{name: "empty scope string", claimName: "scope", claim: "", want: []string{}},
		{name: "scope of the wrong type", claimName: "scope", claim: 42, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := validClaims(idp)
			delete(claims, "scope")
			claims[tc.claimName] = tc.claim

			got, err := verifier.Verify(context.Background(), idp.Sign(claims))
			if tc.wantErr {
				if !errors.Is(err, oidc.ErrMalformed) {
					t.Fatalf("error = %v, want ErrMalformed", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if all := got.AllScopes(); strings.Join(all, " ") != strings.Join(tc.want, " ") {
				t.Fatalf("scopes = %v, want %v", all, tc.want)
			}
			for _, scope := range tc.want {
				if !got.HasScope(scope) {
					t.Errorf("HasScope(%q) = false", scope)
				}
			}
			if got.HasScope("directory.write") {
				t.Error("HasScope reports a scope the token does not carry")
			}
		})
	}
}
