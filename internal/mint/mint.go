// Package mint issues keybroker's own short-lived, scoped access tokens and
// publishes the public keys needed to verify them.
//
// Tokens are JWTs signed with Ed25519 (JWS "EdDSA"), typed "at+jwt" in the
// spirit of RFC 9068. Ed25519 was chosen because it has a single,
// deterministic signing mode, small keys, and no parameter choices to get
// wrong.
package mint

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// MaxTTL is a second, independent cap on minted token lifetime.
const MaxTTL = 15 * time.Minute

// Signer mints tokens.
type Signer struct {
	issuer string
	kid    string
	signer jose.Signer
	jwks   []byte
	now    func() time.Time
}

// Grant describes the token to mint.
type Grant struct {
	Subject      string
	SourceIssuer string
	Audience     string
	Scopes       []string
	Rule         string
	TTL          time.Duration
}

// Issued is a minted token and its metadata.
type Issued struct {
	Token     string
	ID        string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// tokenClaims are the private claims added to minted tokens.
type tokenClaims struct {
	Scope        string `json:"scope"`
	Rule         string `json:"rule"`
	SourceIssuer string `json:"src_iss"`
}

// NewSigner creates a signer for issuer. previous are older public keys that
// are still published in the JWKS so tokens signed before a rotation keep
// verifying until they expire.
func NewSigner(issuer string, key ed25519.PrivateKey, previous []ed25519.PublicKey, now func() time.Time) (*Signer, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("mint: invalid Ed25519 private key")
	}
	if now == nil {
		now = time.Now
	}
	pub := key.Public().(ed25519.PublicKey)
	kid, err := KeyID(pub)
	if err != nil {
		return nil, err
	}
	sig, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: key, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("at+jwt"),
	)
	if err != nil {
		return nil, err
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: kid, Algorithm: string(jose.EdDSA), Use: "sig"}}}
	for _, p := range previous {
		pk, err := KeyID(p)
		if err != nil {
			return nil, err
		}
		if pk == kid {
			continue
		}
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: p, KeyID: pk, Algorithm: string(jose.EdDSA), Use: "sig"})
	}
	jwks, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	return &Signer{issuer: issuer, kid: kid, signer: sig, jwks: jwks, now: now}, nil
}

// KeyID is the RFC 7638 JWK thumbprint (SHA-256, base64url) of pub.
func KeyID(pub ed25519.PublicKey) (string, error) {
	jwk := jose.JSONWebKey{Key: pub}
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

// KID returns the id of the active signing key.
func (s *Signer) KID() string { return s.kid }

// Issuer returns the iss value placed in minted tokens.
func (s *Signer) Issuer() string { return s.issuer }

// JWKS returns the serialized public key set.
func (s *Signer) JWKS() []byte { return s.jwks }

// Mint signs a token for g.
func (s *Signer) Mint(g Grant) (Issued, error) {
	if g.TTL <= 0 || g.TTL > MaxTTL {
		return Issued{}, fmt.Errorf("mint: ttl %s out of range (0, %s]", g.TTL, MaxTTL)
	}
	if g.Subject == "" || g.Audience == "" || len(g.Scopes) == 0 {
		return Issued{}, errors.New("mint: subject, audience and scopes are required")
	}
	id, err := RandomID()
	if err != nil {
		return Issued{}, err
	}
	now := s.now().Truncate(time.Second)
	exp := now.Add(g.TTL)
	std := jwt.Claims{
		Issuer:    s.issuer,
		Subject:   g.Subject,
		Audience:  jwt.Audience{g.Audience},
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
		Expiry:    jwt.NewNumericDate(exp),
		ID:        id,
	}
	priv := tokenClaims{Scope: strings.Join(g.Scopes, " "), Rule: g.Rule, SourceIssuer: g.SourceIssuer}
	tok, err := jwt.Signed(s.signer).Claims(std).Claims(priv).Serialize()
	if err != nil {
		return Issued{}, err
	}
	return Issued{Token: tok, ID: id, IssuedAt: now, ExpiresAt: exp}, nil
}

// RandomID returns 128 random bits, base64url-encoded.
func RandomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// GenerateKeyPEM creates a new Ed25519 key as PKCS#8 PEM.
func GenerateKeyPEM() ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKeyPEM parses a PKCS#8 PEM Ed25519 private key.
func ParsePrivateKeyPEM(b []byte) (ed25519.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("mint: expected a PKCS#8 \"PRIVATE KEY\" PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mint: %w", err)
	}
	ek, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("mint: key is %T, want Ed25519", k)
	}
	return ek, nil
}

// ParsePublicKeyPEM parses a PKIX PEM Ed25519 public key.
func ParsePublicKeyPEM(b []byte) (ed25519.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, errors.New("mint: expected a \"PUBLIC KEY\" PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mint: %w", err)
	}
	ek, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("mint: key is %T, want Ed25519", k)
	}
	return ek, nil
}

// PublicKeyPEM encodes pub as PKIX PEM.
func PublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}
