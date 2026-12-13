package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	maxJWKSBytes   = 1 << 20 // 1 MiB is far more than any real JWKS
	minRSAKeyBits  = 2048
	defaultJWKSTTL = 10 * time.Minute
	// defaultMaxStale bounds how long cached keys are trusted while the
	// issuer's JWKS cannot be fetched. Beyond this, verification fails
	// closed, so a key the issuer has since revoked is not trusted forever.
	defaultMaxStale = time.Hour
	// defaultMinRefresh limits how often an unknown "kid" can force a fetch,
	// so random kids in attacker-supplied tokens cannot turn keybroker into
	// a request amplifier against the issuer.
	defaultMinRefresh = 30 * time.Second
)

// ErrKeyNotFound is returned when no usable key has the requested kid, even
// after a refresh.
var ErrKeyNotFound = errors.New("oidc: signing key not found")

// KeySet is a cached, lazily refreshed remote JWKS.
//
// Refresh policy:
//   - keys are re-fetched when older than TTL;
//   - an unknown kid triggers a refresh (this is how issuer key rotation is
//     picked up), but at most once per MinRefresh;
//   - if a refresh fails, previously fetched keys keep working (an issuer
//     JWKS outage should not take keybroker down for tokens it can still
//     verify), and the failure is reported to the caller only when the
//     requested kid is unknown;
//   - cached keys older than MaxStale are never used.
type KeySet struct {
	URL        string
	Client     *http.Client
	TTL        time.Duration
	MinRefresh time.Duration
	MaxStale   time.Duration
	Now        func() time.Time

	mu          sync.Mutex
	keys        map[string]jose.JSONWebKey
	fetchedAt   time.Time
	lastAttempt time.Time
}

// NewKeySet returns a KeySet for url with production defaults.
func NewKeySet(url string, client *http.Client) *KeySet {
	if client == nil {
		client = DefaultHTTPClient()
	}
	return &KeySet{URL: url, Client: client, TTL: defaultJWKSTTL, MinRefresh: defaultMinRefresh, MaxStale: defaultMaxStale, Now: time.Now}
}

// DefaultHTTPClient is used for JWKS fetches: short timeout and no redirects
// (a redirect could silently move the trust anchor, or downgrade to http).
func DefaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Key returns the public key with the given kid.
func (s *KeySet) Key(ctx context.Context, kid string) (jose.JSONWebKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()

	k, have := s.keys[kid]
	fresh := s.keys != nil && now.Sub(s.fetchedAt) < s.TTL
	if have && fresh {
		return k, nil
	}
	// Either stale or unknown kid: try to refresh, subject to the rate limit.
	var fetchErr error
	if s.lastAttempt.IsZero() || now.Sub(s.lastAttempt) >= s.MinRefresh {
		s.lastAttempt = now
		// The mutex is held across the fetch on purpose: it collapses
		// concurrent refreshes into one request. The HTTP client timeout
		// bounds how long other verifications wait.
		keys, err := s.fetch(ctx)
		if err == nil {
			s.keys, s.fetchedAt = keys, now
		}
		fetchErr = err
	}
	if s.keys != nil && now.Sub(s.fetchedAt) > s.MaxStale {
		return jose.JSONWebKey{}, fmt.Errorf("%w: cached keys too stale and refresh failed: %v", ErrKeyNotFound, fetchErr)
	}
	if k, ok := s.keys[kid]; ok {
		return k, nil
	}
	if fetchErr != nil {
		return jose.JSONWebKey{}, fmt.Errorf("%w: kid %q (refresh failed: %v)", ErrKeyNotFound, kid, fetchErr)
	}
	return jose.JSONWebKey{}, fmt.Errorf("%w: kid %q", ErrKeyNotFound, kid)
}

func (s *KeySet) fetch(ctx context.Context) (map[string]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxJWKSBytes {
		return nil, errors.New("jwks: response too large")
	}
	return ParseJWKS(body)
}

// ParseJWKS parses a JWK Set, keeping only keys that are safe to verify with:
// public, asymmetric, with a kid, with use "sig" (or unset), and with an
// acceptable size. Keys that fail these checks are skipped rather than
// failing the whole set, so one odd key from an issuer does not break
// verification for the others.
func ParseJWKS(b []byte) (map[string]jose.JSONWebKey, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	out := make(map[string]jose.JSONWebKey, len(raw.Keys))
	dupes := map[string]bool{}
	for _, r := range raw.Keys {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(r); err != nil {
			continue
		}
		if k.KeyID == "" || (k.Use != "" && k.Use != "sig") || !k.Valid() || !k.IsPublic() {
			continue
		}
		switch pk := k.Key.(type) {
		case *rsa.PublicKey:
			if pk.N.BitLen() < minRSAKeyBits {
				continue
			}
		case *ecdsa.PublicKey, ed25519.PublicKey:
		default:
			// Rejects "oct" (symmetric) keys among others. A symmetric key
			// published in a JWKS is the root of the classic HS/RS
			// confusion attack.
			continue
		}
		if _, dup := out[k.KeyID]; dup || dupes[k.KeyID] {
			// Ambiguous kid: refuse to pick one.
			delete(out, k.KeyID)
			dupes[k.KeyID] = true
			continue
		}
		out[k.KeyID] = k
	}
	if len(out) == 0 {
		return nil, errors.New("jwks: no usable keys")
	}
	return out, nil
}
