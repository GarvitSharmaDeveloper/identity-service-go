package oidc

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrUnknownKey means the token names a key ID the provider does not publish.
	ErrUnknownKey = errors.New("signing key not found in JWKS")
	// ErrKeysUnavailable means the JWKS could not be fetched and nothing usable is cached.
	ErrKeysUnavailable = errors.New("JWKS unavailable")
)

// KeySetOptions tunes the JWKS cache. Zero values pick the defaults.
type KeySetOptions struct {
	// TTL is how long a fetched key set is trusted before it is refreshed
	// in the background of the next lookup. Default 1 hour.
	TTL time.Duration
	// MinRefreshInterval is the shortest gap between two fetches. It stops a
	// stream of tokens with made-up key IDs from turning every request into
	// an outbound call to the provider. Default 10 seconds.
	MinRefreshInterval time.Duration
	// Now is the clock, replaceable in tests.
	Now func() time.Time
}

// KeySet caches the provider's RSA signing keys by key ID.
//
// Lookups for a cached key take a read lock and never touch the network.
// A lookup for an unknown key ID triggers a refetch, which is how key
// rotation is picked up without a restart.
type KeySet struct {
	url        string
	client     *http.Client
	ttl        time.Duration
	minRefresh time.Duration
	now        func() time.Time

	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time

	// refreshMu serialises refreshes so that many requests arriving with a
	// new key ID at the same moment cause one fetch, not one each.
	refreshMu   sync.Mutex
	lastAttempt time.Time

	fetches atomic.Int64
}

// NewKeySet creates an empty cache for the JWKS at url. Keys are fetched on first use.
func NewKeySet(url string, client *http.Client, opts KeySetOptions) *KeySet {
	if opts.TTL <= 0 {
		opts.TTL = time.Hour
	}
	if opts.MinRefreshInterval <= 0 {
		opts.MinRefreshInterval = 10 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &KeySet{
		url:        url,
		client:     client,
		ttl:        opts.TTL,
		minRefresh: opts.MinRefreshInterval,
		now:        opts.Now,
		keys:       map[string]*rsa.PublicKey{},
	}
}

// Key returns the public key with the given key ID.
func (ks *KeySet) Key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	key, fresh := ks.lookup(kid)
	if key != nil && fresh {
		return key, nil
	}

	// Either the key ID is new (rotation) or the cache is past its TTL.
	if err := ks.refresh(ctx); err != nil {
		if key != nil {
			// A key we already trust stays usable when the provider is
			// briefly unreachable. Failing closed here would turn a JWKS
			// outage into a full API outage.
			return key, nil
		}
		return nil, err
	}
	if key, _ = ks.lookup(kid); key == nil {
		return nil, ErrUnknownKey
	}
	return key, nil
}

// Fetches reports how many times the JWKS endpoint has been called.
func (ks *KeySet) Fetches() int64 { return ks.fetches.Load() }

func (ks *KeySet) lookup(kid string) (key *rsa.PublicKey, fresh bool) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.keys[kid], ks.now().Sub(ks.fetchedAt) < ks.ttl
}

func (ks *KeySet) refresh(ctx context.Context) error {
	ks.refreshMu.Lock()
	defer ks.refreshMu.Unlock()

	// Another goroutine may have refreshed while this one waited for the
	// lock, or the last attempt was moments ago. Either way, do not fetch again.
	if !ks.lastAttempt.IsZero() && ks.now().Sub(ks.lastAttempt) < ks.minRefresh {
		return nil
	}
	ks.lastAttempt = ks.now()

	keys, err := ks.fetch(ctx)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrKeysUnavailable, err)
	}

	ks.mu.Lock()
	// Replace rather than merge: a key the provider has withdrawn must stop
	// being accepted here too.
	ks.keys = keys
	ks.fetchedAt = ks.now()
	ks.mu.Unlock()
	return nil
}

// jwk is one entry of a JSON Web Key Set (RFC 7517), RSA fields only.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (ks *KeySet) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	ks.fetches.Add(1)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ks.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := ks.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s", ks.url, resp.Status)
	}

	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxMetadataBytes)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode JWKS: %w", err)
	}

	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		// Providers publish encryption keys and other key types in the same
		// document. Only RSA signature keys are of interest.
		if k.Kty != "RSA" || k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, err := rsaPublicKey(k)
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS contains no usable RSA signing keys")
	}
	return keys, nil
}

func rsaPublicKey(k jwk) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, err
	}
	e := new(big.Int).SetBytes(eBytes)
	if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
		return nil, errors.New("unreasonable RSA exponent")
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() < 2048 {
		return nil, errors.New("RSA key shorter than 2048 bits")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}
