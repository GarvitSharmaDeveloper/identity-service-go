package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Reasons a token is rejected. Callers match them with errors.Is; the HTTP
// layer never sends the wrapped detail to the client.
var (
	ErrMalformed      = errors.New("token is malformed")
	ErrUnsupportedAlg = errors.New("token signing algorithm is not allowed")
	ErrBadSignature   = errors.New("token signature is invalid")
	ErrExpired        = errors.New("token is expired")
	ErrNotYetValid    = errors.New("token is not valid yet")
	ErrWrongIssuer    = errors.New("token issuer is not the configured provider")
	ErrWrongAudience  = errors.New("token audience does not include this service")
	ErrNonceMismatch  = errors.New("ID token nonce does not match the login request")
)

// Scopes is a list of OAuth scopes. Providers disagree on the JSON shape:
// RFC 9068 and Entra ID use one space-separated string, Okta uses an array.
type Scopes []string

// UnmarshalJSON accepts both shapes.
func (s *Scopes) UnmarshalJSON(data []byte) error {
	var asString string
	if err := json.Unmarshal(data, &asString); err == nil {
		*s = strings.Fields(asString)
		return nil
	}
	var asList []string
	if err := json.Unmarshal(data, &asList); err != nil {
		return errors.New("scope claim must be a string or an array of strings")
	}
	*s = asList
	return nil
}

// Claims are the token claims this service reads.
type Claims struct {
	jwt.RegisteredClaims

	Nonce           string `json:"nonce,omitempty"`
	AuthorizedParty string `json:"azp,omitempty"`

	// Scope is the RFC 9068 claim; Scp is what Entra ID and Okta send.
	Scope Scopes `json:"scope,omitempty"`
	Scp   Scopes `json:"scp,omitempty"`
	// Roles carries Entra ID application permissions. A token from the
	// client credentials grant has no user and therefore no scp; what the
	// calling application may do is listed here instead.
	Roles []string `json:"roles,omitempty"`

	Email             string `json:"email,omitempty"`
	Name              string `json:"name,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
}

// HasScope reports whether the token grants the permission, as a delegated
// scope or as an Entra ID application role of the same name.
func (c *Claims) HasScope(scope string) bool {
	return slices.Contains(c.Scope, scope) || slices.Contains(c.Scp, scope) || slices.Contains(c.Roles, scope)
}

// AllScopes returns the granted permissions from whichever claims carried them.
func (c *Claims) AllScopes() []string {
	all := append([]string{}, c.Scope...)
	for _, s := range append(append([]string{}, c.Scp...), c.Roles...) {
		if !slices.Contains(all, s) {
			all = append(all, s)
		}
	}
	return all
}

// VerifierOptions tunes token validation. Zero values pick the defaults.
type VerifierOptions struct {
	// ClockSkew is the tolerance applied to exp and nbf. Default 60 seconds.
	ClockSkew time.Duration
	// Now is the clock, replaceable in tests.
	Now func() time.Time
}

// Verifier validates JWTs from one issuer for one audience.
// The service runs two: one for ID tokens (audience = client ID) and one
// for API access tokens (audience = the API identifier). They share a KeySet.
type Verifier struct {
	keys   *KeySet
	parser *jwt.Parser
}

// NewVerifier builds a verifier. Issuer and audience are both required;
// a verifier that accepts any audience would accept tokens minted for
// other applications of the same tenant.
func NewVerifier(issuer, audience string, keys *KeySet, opts VerifierOptions) *Verifier {
	if opts.ClockSkew <= 0 {
		opts.ClockSkew = 60 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Verifier{
		keys: keys,
		parser: jwt.NewParser(
			jwt.WithIssuer(issuer),
			jwt.WithAudience(audience),
			jwt.WithExpirationRequired(),
			jwt.WithLeeway(opts.ClockSkew),
			jwt.WithTimeFunc(opts.Now),
		),
	}
}

// Verify checks the signature, issuer, audience and time claims of a JWT
// and returns its claims.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	claims := &Claims{}
	_, err := v.parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		// The algorithm allow-list. The header is attacker-controlled, so
		// the key type must never be chosen from it: "none" would skip the
		// signature, and HS256 would let the public key be used as an HMAC
		// secret. Entra ID and Okta both sign with RS256.
		if t.Method.Alg() != jwt.SigningMethodRS256.Alg() {
			return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlg, t.Method.Alg())
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("%w: token has no kid header", ErrUnknownKey)
		}
		return v.keys.Key(ctx, kid)
	})
	if err != nil {
		return nil, classify(err)
	}
	if claims.Subject == "" {
		return nil, fmt.Errorf("%w: sub claim missing", ErrMalformed)
	}
	return claims, nil
}

// VerifyIDToken runs Verify and then the checks that only apply to ID tokens.
func (v *Verifier) VerifyIDToken(ctx context.Context, raw, clientID, nonce string) (*Claims, error) {
	claims, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	// The nonce ties the ID token to the login request this browser started.
	// Without it, an ID token captured from another login could be injected
	// into the callback.
	if nonce == "" || claims.Nonce != nonce {
		return nil, ErrNonceMismatch
	}
	// OIDC Core 3.1.3.7: with several audiences, azp must name this client.
	if len(claims.Audience) > 1 && claims.AuthorizedParty != clientID {
		return nil, fmt.Errorf("%w: azp is %q", ErrWrongAudience, claims.AuthorizedParty)
	}
	return claims, nil
}

// classify maps the JWT library's errors onto this package's sentinels so
// the rest of the code does not depend on the library.
func classify(err error) error {
	// Errors raised by the key function in Verify arrive wrapped by the
	// library. They already carry the right sentinel.
	for _, own := range []error{ErrUnsupportedAlg, ErrUnknownKey, ErrKeysUnavailable} {
		if errors.Is(err, own) {
			return err
		}
	}
	mapping := []struct{ from, to error }{
		{jwt.ErrTokenSignatureInvalid, ErrBadSignature},
		{jwt.ErrTokenExpired, ErrExpired},
		{jwt.ErrTokenNotValidYet, ErrNotYetValid},
		{jwt.ErrTokenInvalidIssuer, ErrWrongIssuer},
		{jwt.ErrTokenInvalidAudience, ErrWrongAudience},
	}
	for _, m := range mapping {
		if errors.Is(err, m.from) {
			return fmt.Errorf("%w (%v)", m.to, err)
		}
	}
	return fmt.Errorf("%w (%v)", ErrMalformed, err)
}
