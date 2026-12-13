package oidc_test

import (
	"context"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/utkarshlubal/keybroker/internal/oidc"
	"github.com/utkarshlubal/keybroker/internal/testissuer"
)

const (
	issURL = "https://issuer.test"
	aud    = "keybroker-test"
)

var t0 = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type fixture struct {
	iss  *testissuer.Issuer
	srv  *httptest.Server
	keys *oidc.KeySet
	v    *oidc.Verifier
	now  time.Time
}

func newFixture(t *testing.T, algs ...jose.SignatureAlgorithm) *fixture {
	t.Helper()
	iss, err := testissuer.New(issURL)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{iss: iss, now: t0}
	f.srv = httptest.NewServer(iss.JWKSHandler())
	t.Cleanup(f.srv.Close)
	f.keys = oidc.NewKeySet(f.srv.URL, f.srv.Client())
	f.keys.Now = func() time.Time { return f.now }
	if len(algs) == 0 {
		algs = []jose.SignatureAlgorithm{jose.RS256}
	}
	f.v, err = oidc.NewVerifier([]*oidc.Issuer{{
		Issuer: issURL, Audiences: []string{aud}, Algorithms: algs, Keys: f.keys,
	}}, oidc.Options{ClockSkew: 30 * time.Second, MaxLifetime: time.Hour, Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) claims() map[string]any {
	return f.iss.GitHubClaims(aud, "acme/payments", "refs/heads/main", "", f.now)
}

func (f *fixture) sign(t *testing.T, c map[string]any) string {
	t.Helper()
	tok, err := f.iss.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func b64(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// hs256WithPublicKey forges the classic alg-confusion token: HS256 keyed with
// the issuer's RSA public key, which an attacker can download from the JWKS.
func hs256WithPublicKey(t *testing.T, pub *rsa.PublicKey, kid string, claims map[string]any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	secret := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	signing := b64(map[string]string{"alg": "HS256", "typ": "JWT", "kid": kid}) + "." + b64(claims)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func TestVerify(t *testing.T) {
	type tc struct {
		name    string
		token   func(t *testing.T, f *fixture) string
		wantErr error // nil means success
	}
	with := func(mut func(c map[string]any)) func(*testing.T, *fixture) string {
		return func(t *testing.T, f *fixture) string {
			c := f.claims()
			mut(c)
			return f.sign(t, c)
		}
	}
	cases := []tc{
		{"valid", with(func(map[string]any) {}), nil},
		{"audience as array containing ours", with(func(c map[string]any) { c["aud"] = []string{"other", aud} }), nil},
		{"expired", with(func(c map[string]any) {
			c["exp"] = t0.Add(-time.Minute).Unix()
			c["iat"] = t0.Add(-6 * time.Minute).Unix()
		}), oidc.ErrExpired},
		{"expired but within skew", with(func(c map[string]any) { c["exp"] = t0.Add(-10 * time.Second).Unix() }), nil},
		{"exp exactly now minus skew", with(func(c map[string]any) { c["exp"] = t0.Add(-30 * time.Second).Unix() }), oidc.ErrExpired},
		{"nbf in future", with(func(c map[string]any) { c["nbf"] = t0.Add(5 * time.Minute).Unix() }), oidc.ErrNotYetValid},
		{"nbf within skew", with(func(c map[string]any) { c["nbf"] = t0.Add(20 * time.Second).Unix() }), nil},
		{"iat in future", with(func(c map[string]any) { c["iat"] = t0.Add(5 * time.Minute).Unix() }), oidc.ErrIssuedInFuture},
		{"lifetime too long", with(func(c map[string]any) { c["exp"] = t0.Add(48 * time.Hour).Unix() }), oidc.ErrLifetime},
		{"wrong audience", with(func(c map[string]any) { c["aud"] = "someone-else" }), oidc.ErrAudience},
		{"wrong issuer", with(func(c map[string]any) { c["iss"] = "https://evil.test" }), oidc.ErrUnknownIssuer},
		{"issuer differs by trailing slash", with(func(c map[string]any) { c["iss"] = issURL + "/" }), oidc.ErrUnknownIssuer},
		{"missing exp", with(func(c map[string]any) { delete(c, "exp") }), oidc.ErrMissingClaim},
		{"missing iat", with(func(c map[string]any) { delete(c, "iat") }), oidc.ErrMissingClaim},
		{"missing jti", with(func(c map[string]any) { delete(c, "jti") }), oidc.ErrMissingClaim},
		{"missing sub", with(func(c map[string]any) { delete(c, "sub") }), oidc.ErrMissingClaim},
		{"tampered payload", func(t *testing.T, f *fixture) string {
			tok := f.sign(t, f.claims())
			parts := strings.Split(tok, ".")
			c := f.claims()
			c["repository"] = "evil/repo"
			return parts[0] + "." + b64(c) + "." + parts[2]
		}, oidc.ErrSignature},
		{"signed by attacker key with victim kid", func(t *testing.T, f *fixture) string {
			other, err := testissuer.New(issURL)
			if err != nil {
				t.Fatal(err)
			}
			k := other.Active()
			k.KID = f.iss.Active().KID
			tok, err := testissuer.SignWith(k, f.claims())
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}, oidc.ErrSignature},
		{"alg none", func(t *testing.T, f *fixture) string {
			return b64(map[string]string{"alg": "none", "typ": "JWT", "kid": f.iss.Active().KID}) + "." + b64(f.claims()) + "."
		}, oidc.ErrAlgorithm},
		{"alg none uppercase", func(t *testing.T, f *fixture) string {
			return b64(map[string]string{"alg": "NONE", "kid": f.iss.Active().KID}) + "." + b64(f.claims()) + "."
		}, oidc.ErrAlgorithm},
		{"HS256 keyed with RSA public key (alg confusion)", func(t *testing.T, f *fixture) string {
			pub := f.iss.Active().Priv.Public().(*rsa.PublicKey)
			return hs256WithPublicKey(t, pub, f.iss.Active().KID, f.claims())
		}, oidc.ErrAlgorithm},
		{"unknown kid", func(t *testing.T, f *fixture) string {
			k := *f.iss.Active()
			k.KID = "does-not-exist"
			tok, err := testissuer.SignWith(&k, f.claims())
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}, oidc.ErrUnknownKey},
		{"missing kid", func(t *testing.T, f *fixture) string {
			k := *f.iss.Active()
			k.KID = ""
			tok, err := testissuer.SignWith(&k, f.claims())
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}, oidc.ErrMalformed},
		{"garbage", func(*testing.T, *fixture) string { return "not.a.jwt" }, oidc.ErrMalformed},
		{"empty", func(*testing.T, *fixture) string { return "" }, oidc.ErrMalformed},
		{"oversized", func(*testing.T, *fixture) string { return strings.Repeat("a", oidc.MaxTokenBytes+1) }, oidc.ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			got, err := f.v.Verify(context.Background(), c.token(t, f))
			if c.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got.Subject == "" || got.ID == "" || got.All["repository"] != "acme/payments" {
					t.Fatalf("claims not populated: %+v", got)
				}
				return
			}
			if !errors.Is(err, c.wantErr) {
				t.Fatalf("got err %v, want %v", err, c.wantErr)
			}
		})
	}
}

func TestVerifyAlgorithmNotAllowedForIssuer(t *testing.T) {
	// Issuer allows RS256 only; an ES256 token from a key it really publishes
	// must still be rejected.
	f := newFixture(t)
	if _, err := f.iss.AddECKey(); err != nil {
		t.Fatal(err)
	}
	_, err := f.v.Verify(context.Background(), f.sign(t, f.claims()))
	if !errors.Is(err, oidc.ErrAlgorithm) {
		t.Fatalf("got %v, want ErrAlgorithm", err)
	}
}

func TestVerifyES256WhenAllowed(t *testing.T) {
	f := newFixture(t, jose.RS256, jose.ES256)
	if _, err := f.iss.AddECKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Verify(context.Background(), f.sign(t, f.claims())); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyKeyAlgMismatch(t *testing.T) {
	// JWKS key says ES256 but token header says RS256 with that kid: the
	// RSA/EC mismatch must be caught before signature verification.
	f := newFixture(t, jose.RS256, jose.ES256)
	ec, err := f.iss.AddECKey()
	if err != nil {
		t.Fatal(err)
	}
	// Sign with an unrelated RSA key, borrowing the EC key's kid.
	other, err := testissuer.New(issURL)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey := *other.Active()
	rsaKey.KID = ec.KID
	tok, err := testissuer.SignWith(&rsaKey, f.claims())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Verify(context.Background(), tok); !errors.Is(err, oidc.ErrAlgorithm) {
		t.Fatalf("got %v, want ErrAlgorithm", err)
	}
}

func TestVerifyRotatedKey(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.v.Verify(ctx, f.sign(t, f.claims())); err != nil {
		t.Fatal(err)
	}
	// Issuer rotates. The new kid is unknown to the cache, which must refresh
	// (the min-refresh window has passed).
	if _, err := f.iss.Rotate(); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Minute)
	if _, err := f.v.Verify(ctx, f.sign(t, f.claims())); err != nil {
		t.Fatalf("token from rotated key rejected: %v", err)
	}
}

func TestVerifyRejectsEmbeddedJWK(t *testing.T) {
	f := newFixture(t)
	k := f.iss.Active()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k.Priv},
		(&jose.SignerOptions{EmbedJWK: true}).WithHeader("kid", k.KID))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(f.claims())
	jws, err := s.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := jws.CompactSerialize()
	if _, err := f.v.Verify(context.Background(), tok); !errors.Is(err, oidc.ErrMalformed) {
		t.Fatalf("got %v, want ErrMalformed", err)
	}
}

func TestNewVerifierRejectsSymmetric(t *testing.T) {
	for _, alg := range []jose.SignatureAlgorithm{jose.HS256, "none"} {
		_, err := oidc.NewVerifier([]*oidc.Issuer{{Issuer: issURL, Audiences: []string{aud}, Algorithms: []jose.SignatureAlgorithm{alg}}}, oidc.Options{})
		if err == nil {
			t.Errorf("%s accepted", alg)
		}
	}
}

func TestReasonCodes(t *testing.T) {
	if got := oidc.Reason(errors.Join(oidc.ErrExpired)); got != "expired" {
		t.Fatalf("got %q", got)
	}
	if got := oidc.Reason(errors.New("x")); got != "invalid_token" {
		t.Fatalf("got %q", got)
	}
}
