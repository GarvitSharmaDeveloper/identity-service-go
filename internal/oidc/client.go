package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Client authentication methods for the token endpoint (RFC 6749 section 2.3.1).
const (
	AuthMethodBasic = "client_secret_basic"
	AuthMethodPost  = "client_secret_post"
)

// Client runs the authorization code flow against one provider.
type Client struct {
	Provider     *ProviderMetadata
	ClientID     string
	ClientSecret string // empty for a public client, which then relies on PKCE alone
	AuthMethod   string
	RedirectURL  string
	Scopes       []string
	HTTP         *http.Client
}

// TokenResponse is a successful token endpoint response.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	IDToken     string `json:"id_token"`
	Scope       string `json:"scope"`
}

// TokenError is an OAuth error response from the token endpoint (RFC 6749 section 5.2).
type TokenError struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *TokenError) Error() string {
	return fmt.Sprintf("token endpoint returned %d %s: %s", e.Status, e.Code, e.Description)
}

// AuthCodeURL builds the authorization request the browser is redirected to.
func (c *Client) AuthCodeURL(state, nonce, codeChallenge string) string {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.ClientID},
		"redirect_uri":          {c.RedirectURL},
		"scope":                 {strings.Join(c.Scopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(c.Provider.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return c.Provider.AuthorizationEndpoint + sep + q.Encode()
}

// Exchange trades an authorization code and its PKCE verifier for tokens.
func (c *Client) Exchange(ctx context.Context, code, codeVerifier string) (*TokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {c.RedirectURL},
		"code_verifier": {codeVerifier},
	}

	useBasic := c.ClientSecret != "" && c.AuthMethod != AuthMethodPost
	if !useBasic {
		form.Set("client_id", c.ClientID)
		if c.ClientSecret != "" {
			form.Set("client_secret", c.ClientSecret)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Provider.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if useBasic {
		// RFC 6749 says the ID and secret are form-encoded before they go
		// into the Basic header. Entra ID secrets contain characters such
		// as '~' and '+', so this is not a formality.
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return nil, fmt.Errorf("token request: read body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		tokenErr := &TokenError{Status: resp.StatusCode}
		// The body is JSON for a well-behaved provider; if it is not, the
		// status code alone still tells the story.
		_ = json.Unmarshal(body, tokenErr)
		return nil, tokenErr
	}

	var tok TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("token request: decode response: %w", err)
	}
	if tok.IDToken == "" {
		return nil, fmt.Errorf("token request: response has no id_token (was the openid scope requested?)")
	}
	return &tok, nil
}

// EndSessionURL builds the RP-initiated logout URL, or "" when the provider
// does not publish an end_session_endpoint.
func (c *Client) EndSessionURL(idTokenHint, postLogoutRedirectURL string) string {
	if c.Provider.EndSessionEndpoint == "" {
		return ""
	}
	q := url.Values{"post_logout_redirect_uri": {postLogoutRedirectURL}}
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	sep := "?"
	if strings.Contains(c.Provider.EndSessionEndpoint, "?") {
		sep = "&"
	}
	return c.Provider.EndSessionEndpoint + sep + q.Encode()
}
