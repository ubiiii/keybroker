// Package oidc verifies inbound OIDC ID tokens (JWTs) from trusted issuers.
//
// What is checked, in order:
//  1. size and compact-JWS shape; algorithm in the allow-list (never "none",
//     never HS*) — enforced by go-jose before any crypto runs;
//  2. exactly one signature, with a "kid" header;
//  3. the (unverified) "iss" selects a configured issuer; nothing else is
//     trusted before the signature check;
//  4. the header "alg" is allowed for that issuer, and the JWKS key type
//     agrees with it (and with the key's own "alg", if published);
//  5. signature;
//  6. iss (exact), aud (intersection), exp/nbf/iat with bounded skew,
//     maximum lifetime, and presence of sub and jti.
package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// MaxTokenBytes bounds the size of an inbound token.
const MaxTokenBytes = 16 << 10

// Verification errors. They are wrapped with detail; use errors.Is.
var (
	ErrMalformed      = errors.New("malformed token")
	ErrAlgorithm      = errors.New("algorithm not allowed")
	ErrUnknownIssuer  = errors.New("untrusted issuer")
	ErrUnknownKey     = errors.New("unknown signing key")
	ErrSignature      = errors.New("invalid signature")
	ErrExpired        = errors.New("token expired")
	ErrNotYetValid    = errors.New("token not yet valid")
	ErrIssuedInFuture = errors.New("token issued in the future")
	ErrAudience       = errors.New("audience mismatch")
	ErrLifetime       = errors.New("token lifetime too long")
	ErrMissingClaim   = errors.New("required claim missing")
)

// Reason maps a verification error to a short code for audit logs.
func Reason(err error) string {
	for _, e := range []struct {
		err  error
		code string
	}{
		{ErrMalformed, "malformed"},
		{ErrAlgorithm, "alg_not_allowed"},
		{ErrUnknownIssuer, "untrusted_issuer"},
		{ErrUnknownKey, "unknown_kid"},
		{ErrSignature, "bad_signature"},
		{ErrExpired, "expired"},
		{ErrNotYetValid, "not_yet_valid"},
		{ErrIssuedInFuture, "iat_in_future"},
		{ErrAudience, "bad_audience"},
		{ErrLifetime, "lifetime_too_long"},
		{ErrMissingClaim, "missing_claim"},
	} {
		if errors.Is(err, e.err) {
			return e.code
		}
	}
	return "invalid_token"
}

// Issuer is one trusted issuer.
type Issuer struct {
	Issuer     string
	Audiences  []string
	Algorithms []jose.SignatureAlgorithm
	Keys       KeyProvider
}

// KeyProvider returns a verification key by kid. *KeySet implements it.
type KeyProvider interface {
	Key(ctx context.Context, kid string) (jose.JSONWebKey, error)
}

// Verifier verifies tokens from a fixed set of issuers.
type Verifier struct {
	issuers     map[string]*Issuer
	allAlgs     []jose.SignatureAlgorithm
	skew        time.Duration
	maxLifetime time.Duration
	now         func() time.Time
}

// Options configure a Verifier.
type Options struct {
	ClockSkew   time.Duration
	MaxLifetime time.Duration
	Now         func() time.Time
}

// NewVerifier builds a verifier. It refuses symmetric algorithms and "none".
func NewVerifier(issuers []*Issuer, o Options) (*Verifier, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxLifetime <= 0 {
		o.MaxLifetime = time.Hour
	}
	v := &Verifier{issuers: map[string]*Issuer{}, skew: o.ClockSkew, maxLifetime: o.MaxLifetime, now: o.Now}
	for _, is := range issuers {
		if len(is.Audiences) == 0 {
			return nil, fmt.Errorf("issuer %q: no audiences", is.Issuer)
		}
		for _, a := range is.Algorithms {
			if keyTypeFor(a) == "" {
				return nil, fmt.Errorf("issuer %q: algorithm %q not allowed", is.Issuer, a)
			}
			if !slices.Contains(v.allAlgs, a) {
				v.allAlgs = append(v.allAlgs, a)
			}
		}
		v.issuers[is.Issuer] = is
	}
	if len(v.issuers) == 0 || len(v.allAlgs) == 0 {
		return nil, errors.New("no issuers or algorithms configured")
	}
	return v, nil
}

// Claims are the verified claims of an inbound token.
type Claims struct {
	Issuer    string
	Subject   string
	ID        string
	Audience  []string
	IssuedAt  time.Time
	NotBefore time.Time
	Expiry    time.Time
	// All holds every claim, for policy matching.
	All map[string]any
}

// Verify checks raw and returns its claims.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	if len(raw) == 0 || len(raw) > MaxTokenBytes {
		return nil, fmt.Errorf("%w: bad length", ErrMalformed)
	}
	// ParseSigned rejects any "alg" outside the list before anything else
	// happens, which is the primary defence against alg=none and HS/RS
	// confusion. The per-issuer and per-key checks below are defence in
	// depth.
	tok, err := jwt.ParseSigned(raw, v.allAlgs)
	if err != nil {
		var algErr *jose.ErrUnexpectedSignatureAlgorithm
		if errors.As(err, &algErr) {
			return nil, fmt.Errorf("%w: %v", ErrAlgorithm, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if len(tok.Headers) != 1 {
		return nil, fmt.Errorf("%w: expected exactly one signature", ErrMalformed)
	}
	h := tok.Headers[0]
	if h.KeyID == "" {
		return nil, fmt.Errorf("%w: missing kid", ErrMalformed)
	}
	if h.JSONWebKey != nil {
		// An embedded "jwk" header must never be used as the verification
		// key; we ignore it, but reject the token to make attempts visible.
		return nil, fmt.Errorf("%w: embedded jwk header not accepted", ErrMalformed)
	}

	// Select the issuer using the unverified "iss". This value is used only
	// to choose which keys to verify with; it is re-checked after.
	var peek struct {
		Issuer string `json:"iss"`
	}
	if err := tok.UnsafeClaimsWithoutVerification(&peek); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	is, ok := v.issuers[peek.Issuer]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownIssuer, peek.Issuer)
	}
	alg := jose.SignatureAlgorithm(h.Algorithm)
	if !slices.Contains(is.Algorithms, alg) {
		return nil, fmt.Errorf("%w: %s for issuer %q", ErrAlgorithm, alg, is.Issuer)
	}

	key, err := is.Keys.Key(ctx, h.KeyID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnknownKey, err)
	}
	if err := keyMatchesAlg(key, alg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAlgorithm, err)
	}

	var std jwt.Claims
	all := map[string]any{}
	if err := tok.Claims(key.Key, &std, &all); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}

	// From here on the claims are authentic.
	if std.Issuer != is.Issuer {
		return nil, fmt.Errorf("%w: iss changed after verification", ErrUnknownIssuer)
	}
	if !slices.ContainsFunc(is.Audiences, func(a string) bool { return slices.Contains(std.Audience, a) }) {
		return nil, fmt.Errorf("%w: got %q", ErrAudience, []string(std.Audience))
	}
	if std.Expiry == nil {
		return nil, fmt.Errorf("%w: exp", ErrMissingClaim)
	}
	if std.IssuedAt == nil {
		return nil, fmt.Errorf("%w: iat", ErrMissingClaim)
	}
	if std.Subject == "" {
		return nil, fmt.Errorf("%w: sub", ErrMissingClaim)
	}
	if std.ID == "" {
		// jti is needed for replay protection.
		return nil, fmt.Errorf("%w: jti", ErrMissingClaim)
	}
	now := v.now()
	exp, iat := std.Expiry.Time(), std.IssuedAt.Time()
	if !now.Add(-v.skew).Before(exp) {
		return nil, fmt.Errorf("%w: exp %s", ErrExpired, exp.UTC().Format(time.RFC3339))
	}
	if iat.After(now.Add(v.skew)) {
		return nil, fmt.Errorf("%w: iat %s", ErrIssuedInFuture, iat.UTC().Format(time.RFC3339))
	}
	var nbf time.Time
	if std.NotBefore != nil {
		nbf = std.NotBefore.Time()
		if nbf.After(now.Add(v.skew)) {
			return nil, fmt.Errorf("%w: nbf %s", ErrNotYetValid, nbf.UTC().Format(time.RFC3339))
		}
	}
	if exp.Sub(iat) > v.maxLifetime {
		return nil, fmt.Errorf("%w: %s", ErrLifetime, exp.Sub(iat))
	}

	return &Claims{
		Issuer:    std.Issuer,
		Subject:   std.Subject,
		ID:        std.ID,
		Audience:  []string(std.Audience),
		IssuedAt:  iat,
		NotBefore: nbf,
		Expiry:    exp,
		All:       all,
	}, nil
}

// keyTypeFor returns the expected JWK key family for alg, or "" if alg is not
// acceptable at all.
func keyTypeFor(alg jose.SignatureAlgorithm) string {
	switch alg {
	case jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512:
		return "RSA"
	case jose.ES256, jose.ES384, jose.ES512:
		return "EC"
	case jose.EdDSA:
		return "OKP"
	default:
		return ""
	}
}

func keyMatchesAlg(k jose.JSONWebKey, alg jose.SignatureAlgorithm) error {
	if k.Algorithm != "" && k.Algorithm != string(alg) {
		return fmt.Errorf("key %q is for %s, token says %s", k.KeyID, k.Algorithm, alg)
	}
	switch pk := k.Key.(type) {
	case *rsa.PublicKey:
		if keyTypeFor(alg) == "RSA" {
			return nil
		}
	case *ecdsa.PublicKey:
		want := map[jose.SignatureAlgorithm]elliptic.Curve{
			jose.ES256: elliptic.P256(), jose.ES384: elliptic.P384(), jose.ES512: elliptic.P521(),
		}[alg]
		if want != nil && pk.Curve == want {
			return nil
		}
	case ed25519.PublicKey:
		if alg == jose.EdDSA {
			return nil
		}
	}
	return fmt.Errorf("key %q (%T) cannot verify %s", k.KeyID, k.Key, alg)
}
