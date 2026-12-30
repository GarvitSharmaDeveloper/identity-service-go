// Package oidc implements the relying-party side of OpenID Connect:
// discovery, the authorization code flow with PKCE, a JWKS cache and
// token validation.
package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxMetadataBytes caps how much of a discovery, JWKS or token response is read.
// These documents are a few KB; anything larger is a misbehaving server.
const maxMetadataBytes = 1 << 20

// ProviderMetadata is the part of the discovery document this service uses.
// Field names follow OpenID Connect Discovery 1.0.
type ProviderMetadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint,omitempty"`
}

// Discover fetches {issuer}/.well-known/openid-configuration and checks it.
func Discover(ctx context.Context, client *http.Client, issuer string) (*ProviderMetadata, error) {
	issuer = strings.TrimRight(issuer, "/")
	url := issuer + "/.well-known/openid-configuration"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc discovery: %s returned %s", url, resp.Status)
	}

	var meta ProviderMetadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxMetadataBytes)).Decode(&meta); err != nil {
		return nil, fmt.Errorf("oidc discovery: decode metadata: %w", err)
	}

	// The spec requires the issuer in the document to be identical to the one
	// used to build the URL. Skipping this check lets a document served from
	// one host claim to speak for another issuer.
	if strings.TrimRight(meta.Issuer, "/") != issuer {
		return nil, fmt.Errorf("oidc discovery: issuer mismatch: configured %q, document says %q", issuer, meta.Issuer)
	}
	switch {
	case meta.AuthorizationEndpoint == "":
		return nil, fmt.Errorf("oidc discovery: authorization_endpoint missing")
	case meta.TokenEndpoint == "":
		return nil, fmt.Errorf("oidc discovery: token_endpoint missing")
	case meta.JWKSURI == "":
		return nil, fmt.Errorf("oidc discovery: jwks_uri missing")
	}
	return &meta, nil
}
