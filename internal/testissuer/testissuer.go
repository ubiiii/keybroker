// Package testissuer is a tiny in-memory OIDC token issuer used by tests and
// by the local demo (cmd/fakeissuer). It is NOT an identity provider: it signs
// whatever claims it is asked to. Never expose it beyond localhost.
package testissuer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Key is one signing key.
type Key struct {
	KID  string
	Alg  jose.SignatureAlgorithm
	Priv crypto.Signer
}

// Issuer signs tokens and serves its JWKS.
type Issuer struct {
	URL string

	mu      sync.Mutex
	keys    []*Key // keys[0] is the active key
	counter int
}

// New creates an issuer with one RSA-2048 key.
func New(url string) (*Issuer, error) {
	i := &Issuer{URL: url}
	if _, err := i.Rotate(); err != nil {
		return nil, err
	}
	return i, nil
}

// Rotate adds a new RSA key and makes it active. Old keys stay published.
func (i *Issuer) Rotate() (*Key, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return i.AddKey(priv, jose.RS256), nil
}

// AddKey publishes priv and makes it the active key.
func (i *Issuer) AddKey(priv crypto.Signer, alg jose.SignatureAlgorithm) *Key {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.counter++
	k := &Key{KID: fmt.Sprintf("key-%d", i.counter), Alg: alg, Priv: priv}
	i.keys = append([]*Key{k}, i.keys...)
	return k
}

// AddECKey adds a P-256 key for ES256 and makes it active.
func (i *Issuer) AddECKey() (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return i.AddKey(priv, jose.ES256), nil
}

// RetireAllButActive unpublishes every key except the active one.
func (i *Issuer) RetireAllButActive() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.keys = i.keys[:1]
}

// Active returns the active key.
func (i *Issuer) Active() *Key {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.keys[0]
}

// JWKS returns the public key set as JSON.
func (i *Issuer) JWKS() []byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	set := jose.JSONWebKeySet{}
	for _, k := range i.keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: k.Priv.Public(), KeyID: k.KID, Algorithm: string(k.Alg), Use: "sig"})
	}
	b, _ := json.Marshal(set)
	return b
}

// JWKSHandler serves the JWKS.
func (i *Issuer) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(i.JWKS())
	})
}

// Sign signs claims with the active key.
func (i *Issuer) Sign(claims map[string]any) (string, error) {
	return SignWith(i.Active(), claims)
}

// SignWith signs claims with k.
func SignWith(k *Key, claims map[string]any) (string, error) {
	s, err := jose.NewSigner(
		jose.SigningKey{Algorithm: k.Alg, Key: jose.JSONWebKey{Key: k.Priv, KeyID: k.KID}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return "", err
	}
	return jwt.Signed(s).Claims(claims).Serialize()
}

// GitHubClaims returns claims shaped like a GitHub Actions OIDC token.
func (i *Issuer) GitHubClaims(aud, repo, ref, env string, now time.Time) map[string]any {
	sub := "repo:" + repo + ":ref:" + ref
	if env != "" {
		sub = "repo:" + repo + ":environment:" + env
	}
	jti := make([]byte, 12)
	_, _ = rand.Read(jti)
	c := map[string]any{
		"iss":              i.URL,
		"aud":              aud,
		"sub":              sub,
		"jti":              fmt.Sprintf("%x", jti),
		"iat":              now.Unix(),
		"nbf":              now.Unix(),
		"exp":              now.Add(5 * time.Minute).Unix(),
		"repository":       repo,
		"repository_owner": ownerOf(repo),
		"ref":              ref,
		"event_name":       "push",
		"workflow":         "deploy",
	}
	if env != "" {
		c["environment"] = env
	}
	return c
}

func ownerOf(repo string) string {
	for j := 0; j < len(repo); j++ {
		if repo[j] == '/' {
			return repo[:j]
		}
	}
	return repo
}
