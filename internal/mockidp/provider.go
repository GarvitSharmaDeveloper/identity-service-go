// Package mockidp is a small OpenID Connect provider for tests and local
// demos. It implements just enough of the protocol to exercise a relying
// party honestly: discovery, a JWKS with key rotation, the authorization
// code flow with mandatory PKCE, and the client credentials grant.
//
// It is not a real identity provider. There are no passwords, no consent,
// and state lives in memory.
package mockidp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Client is a registered OAuth client.
type Client struct {
	ID           string
	Secret       string // empty for a public client
	RedirectURIs []string
}

// User is an account that can sign in.
type User struct {
	Subject  string
	Username string
	Email    string
	Name     string
}

// Options configures a Provider.
type Options struct {
	Clients []Client
	Users   []User
	// APIAudience is the "aud" of issued access tokens.
	APIAudience string
	// AutoApproveUser skips the sign-in page and signs this username in
	// immediately. Tests set it; the local demo leaves it empty.
	AutoApproveUser string
	// TokenTTL is the lifetime of issued tokens. Default 1 hour.
	TokenTTL time.Duration
}

// Provider is the mock identity provider.
type Provider struct {
	opts Options

	mu     sync.Mutex
	issuer string
	keys   []signingKey // newest first; keys[0] signs
	codes  map[string]authCode
	// mutateIDToken is the test hook installed by SetIDTokenMutator.
	mutateIDToken func(claims jwt.MapClaims)
}

type signingKey struct {
	kid string
	key *rsa.PrivateKey
}

// authCode is what the provider remembers between /authorize and /token.
type authCode struct {
	clientID      string
	redirectURI   string
	codeChallenge string
	nonce         string
	scope         string
	user          User
	expiresAt     time.Time
}

// New creates a provider with one freshly generated signing key.
// Call SetIssuer once the listen address is known.
func New(opts Options) *Provider {
	if opts.TokenTTL <= 0 {
		opts.TokenTTL = time.Hour
	}
	p := &Provider{opts: opts, codes: map[string]authCode{}}
	p.RotateKey()
	return p
}

// SetIssuer sets the issuer URL, which is also the base of every endpoint.
func (p *Provider) SetIssuer(issuer string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.issuer = strings.TrimRight(issuer, "/")
}

// Issuer returns the issuer URL.
func (p *Provider) Issuer() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.issuer
}

// SetIDTokenMutator installs a function that edits the ID token claims just
// before signing, or removes it when fn is nil. Tests use it to make the
// provider issue tokens a real one never would: wrong audience, stale
// nonce, already expired.
func (p *Provider) SetIDTokenMutator(fn func(claims jwt.MapClaims)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mutateIDToken = fn
}

// RotateKey generates a new signing key and starts signing with it. The
// previous key stays in the JWKS so tokens it signed remain verifiable,
// which is how real providers roll keys. It returns the new key ID.
func (p *Provider) RotateKey() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic("mockidp: generate RSA key: " + err.Error())
	}
	kidBytes := make([]byte, 8)
	rand.Read(kidBytes)
	kid := hex.EncodeToString(kidBytes)

	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = append([]signingKey{{kid: kid, key: key}}, p.keys...)
	return kid
}

// RetireOldKeys removes every key except the current one from the JWKS.
// Tokens signed by a retired key must stop verifying.
func (p *Provider) RetireOldKeys() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = p.keys[:1]
}

// Sign signs arbitrary claims with the current key. Tests use it to mint
// tokens with exactly the claims a case needs.
func (p *Provider) Sign(claims jwt.MapClaims) string {
	p.mu.Lock()
	current := p.keys[0]
	p.mu.Unlock()

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = current.kid
	signed, err := token.SignedString(current.key)
	if err != nil {
		panic("mockidp: sign token: " + err.Error())
	}
	return signed
}

// AccessToken mints a valid access token for the configured API audience.
func (p *Provider) AccessToken(subject string, scopes ...string) string {
	now := time.Now()
	return p.Sign(jwt.MapClaims{
		"iss":   p.Issuer(),
		"sub":   subject,
		"aud":   p.opts.APIAudience,
		"iat":   now.Unix(),
		"exp":   now.Add(p.opts.TokenTTL).Unix(),
		"scope": strings.Join(scopes, " "),
	})
}

// Handler returns the provider's HTTP API.
func (p *Provider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /logout", p.logout)
	return mux
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	issuer := p.Issuer()
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/authorize",
		"token_endpoint":                        issuer + "/token",
		"jwks_uri":                              issuer + "/jwks",
		"end_session_endpoint":                  issuer + "/logout",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "client_credentials"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
	})
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	keys := make([]map[string]string, 0, len(p.keys))
	for _, k := range p.keys {
		pub := k.key.PublicKey
		keys = append(keys, map[string]string{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": k.kid,
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		})
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

// authorize handles the authorization request. GET shows the sign-in page
// (or approves at once when AutoApproveUser is set); POST is that page's
// form coming back with the chosen user.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	params := r.Form

	// Until the client and redirect URI are verified, errors must be shown
	// here and not redirected: redirecting to an unregistered URI is an
	// open redirect.
	client, ok := p.client(params.Get("client_id"))
	if !ok {
		http.Error(w, "unknown client_id", http.StatusBadRequest)
		return
	}
	redirectURI := params.Get("redirect_uri")
	if !slices.Contains(client.RedirectURIs, redirectURI) {
		http.Error(w, "redirect_uri is not registered for this client", http.StatusBadRequest)
		return
	}

	state := params.Get("state")
	switch {
	case params.Get("response_type") != "code":
		redirectWithError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported")
		return
	case !slices.Contains(strings.Fields(params.Get("scope")), "openid"):
		redirectWithError(w, r, redirectURI, state, "invalid_scope", "the openid scope is required")
		return
	case params.Get("code_challenge") == "" || params.Get("code_challenge_method") != "S256":
		redirectWithError(w, r, redirectURI, state, "invalid_request", "PKCE with code_challenge_method=S256 is required")
		return
	}

	username := p.opts.AutoApproveUser
	if r.Method == http.MethodPost {
		username = params.Get("username")
	}
	if username == "" {
		p.signInPage(w, params)
		return
	}
	user, ok := p.user(username)
	if !ok {
		redirectWithError(w, r, redirectURI, state, "access_denied", "unknown user")
		return
	}

	code := randomString(24)
	p.mu.Lock()
	p.codes[code] = authCode{
		clientID:      client.ID,
		redirectURI:   redirectURI,
		codeChallenge: params.Get("code_challenge"),
		nonce:         params.Get("nonce"),
		scope:         params.Get("scope"),
		user:          user,
		expiresAt:     time.Now().Add(time.Minute),
	}
	p.mu.Unlock()

	q := url.Values{"code": {code}}
	if state != "" {
		q.Set("state", state)
	}
	http.Redirect(w, r, redirectURI+"?"+q.Encode(), http.StatusFound)
}

var signInTemplate = template.Must(template.New("signin").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Mock IdP sign-in</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 28rem; margin: 4rem auto">
<h1>Mock identity provider</h1>
<p>Choose who to sign in as. There are no passwords here; this provider exists for local testing.</p>
<form method="post" action="authorize">
{{range $name, $values := .Params}}{{range $values}}<input type="hidden" name="{{$name}}" value="{{.}}">
{{end}}{{end}}
{{range .Users}}<p><button type="submit" name="username" value="{{.Username}}">{{.Name}} ({{.Email}})</button></p>
{{end}}
</form>
</body></html>`))

func (p *Provider) signInPage(w http.ResponseWriter, params url.Values) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	signInTemplate.Execute(w, map[string]any{"Params": params, "Users": p.opts.Users})
}

// token handles the token endpoint for both supported grants.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	client, ok := p.authenticateClient(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="mockidp"`)
		tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}

	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		p.authorizationCodeGrant(w, r, client)
	case "client_credentials":
		p.clientCredentialsGrant(w, r, client)
	default:
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or client_credentials")
	}
}

func (p *Provider) authorizationCodeGrant(w http.ResponseWriter, r *http.Request, client Client) {
	code := r.PostForm.Get("code")

	// Look the code up and delete it in one step: a code is redeemable
	// once, even when the first attempt fails a later check.
	p.mu.Lock()
	grant, ok := p.codes[code]
	delete(p.codes, code)
	p.mu.Unlock()

	switch {
	case !ok || time.Now().After(grant.expiresAt):
		tokenError(w, http.StatusBadRequest, "invalid_grant", "authorization code is unknown, used or expired")
		return
	case grant.clientID != client.ID:
		tokenError(w, http.StatusBadRequest, "invalid_grant", "authorization code was issued to another client")
		return
	case grant.redirectURI != r.PostForm.Get("redirect_uri"):
		tokenError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match the authorization request")
		return
	}

	verifier := r.PostForm.Get("code_verifier")
	if verifier == "" {
		tokenError(w, http.StatusBadRequest, "invalid_grant", "code_verifier is required")
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(challenge), []byte(grant.codeChallenge)) != 1 {
		tokenError(w, http.StatusBadRequest, "invalid_grant", "code_verifier does not match the code_challenge")
		return
	}

	now := time.Now()
	exp := now.Add(p.opts.TokenTTL)
	idClaims := jwt.MapClaims{
		"iss":                p.Issuer(),
		"sub":                grant.user.Subject,
		"aud":                client.ID,
		"iat":                now.Unix(),
		"exp":                exp.Unix(),
		"nonce":              grant.nonce,
		"email":              grant.user.Email,
		"name":               grant.user.Name,
		"preferred_username": grant.user.Username,
	}
	p.mu.Lock()
	mutate := p.mutateIDToken
	p.mu.Unlock()
	if mutate != nil {
		mutate(idClaims)
	}
	accessClaims := jwt.MapClaims{
		"iss":       p.Issuer(),
		"sub":       grant.user.Subject,
		"aud":       p.opts.APIAudience,
		"iat":       now.Unix(),
		"exp":       exp.Unix(),
		"scope":     grant.scope,
		"client_id": client.ID,
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token_type":   "Bearer",
		"expires_in":   int(p.opts.TokenTTL.Seconds()),
		"scope":        grant.scope,
		"id_token":     p.Sign(idClaims),
		"access_token": p.Sign(accessClaims),
	})
}

func (p *Provider) clientCredentialsGrant(w http.ResponseWriter, r *http.Request, client Client) {
	if client.Secret == "" {
		tokenError(w, http.StatusBadRequest, "unauthorized_client", "public clients cannot use client_credentials")
		return
	}
	scope := r.PostForm.Get("scope")
	now := time.Now()
	writeJSON(w, http.StatusOK, map[string]any{
		"token_type": "Bearer",
		"expires_in": int(p.opts.TokenTTL.Seconds()),
		"scope":      scope,
		"access_token": p.Sign(jwt.MapClaims{
			"iss":       p.Issuer(),
			"sub":       client.ID,
			"aud":       p.opts.APIAudience,
			"iat":       now.Unix(),
			"exp":       now.Add(p.opts.TokenTTL).Unix(),
			"scope":     scope,
			"client_id": client.ID,
		}),
	})
}

// logout is the end_session_endpoint. The mock keeps no sign-in session of
// its own, so it only sends the browser back.
func (p *Provider) logout(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("post_logout_redirect_uri")
	if target != "" && p.sameOriginAsAnyRedirectURI(target) {
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("Signed out.\n"))
}

// authenticateClient accepts client_secret_basic, client_secret_post and,
// for public clients, no secret at all.
func (p *Provider) authenticateClient(r *http.Request) (Client, bool) {
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if basicID, basicSecret, ok := r.BasicAuth(); ok {
		// The credentials are form-encoded inside the Basic header (RFC 6749 section 2.3.1).
		id, _ = url.QueryUnescape(basicID)
		secret, _ = url.QueryUnescape(basicSecret)
	}
	client, ok := p.client(id)
	if !ok {
		return Client{}, false
	}
	if subtle.ConstantTimeCompare([]byte(secret), []byte(client.Secret)) != 1 {
		return Client{}, false
	}
	return client, true
}

func (p *Provider) client(id string) (Client, bool) {
	for _, c := range p.opts.Clients {
		if c.ID == id {
			return c, true
		}
	}
	return Client{}, false
}

func (p *Provider) user(username string) (User, bool) {
	for _, u := range p.opts.Users {
		if u.Username == username {
			return u, true
		}
	}
	return User{}, false
}

func (p *Provider) sameOriginAsAnyRedirectURI(target string) bool {
	t, err := url.Parse(target)
	if err != nil {
		return false
	}
	for _, c := range p.opts.Clients {
		for _, registered := range c.RedirectURIs {
			if u, err := url.Parse(registered); err == nil && u.Scheme == t.Scheme && u.Host == t.Host {
				return true
			}
		}
	}
	return false
}

func redirectWithError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, description string) {
	q := url.Values{"error": {code}, "error_description": {description}}
	if state != "" {
		q.Set("state", state)
	}
	http.Redirect(w, r, redirectURI+"?"+q.Encode(), http.StatusFound)
}

func tokenError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func randomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
