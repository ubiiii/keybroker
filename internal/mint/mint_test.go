package mint_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/utkarshlubal/keybroker/internal/mint"
)

func newSigner(t *testing.T, now time.Time, prev ...ed25519.PublicKey) (*mint.Signer, ed25519.PrivateKey) {
	t.Helper()
	pemKey, err := mint.GenerateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	k, err := mint.ParsePrivateKeyPEM(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := mint.NewSigner("https://kb.test", k, prev, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return s, k
}

func TestMintVerifiesAgainstJWKS(t *testing.T) {
	now := time.Now()
	s, _ := newSigner(t, now)
	iss, err := s.Mint(mint.Grant{Subject: "repo:acme/x:ref:refs/heads/main", SourceIssuer: "https://gh", Audience: "deployer", Scopes: []string{"a", "b"}, Rule: "r1", TTL: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	var set jose.JSONWebKeySet
	if err := json.Unmarshal(s.JWKS(), &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 || !set.Keys[0].IsPublic() {
		t.Fatalf("JWKS must contain exactly one public key: %s", s.JWKS())
	}
	if strings.Contains(string(s.JWKS()), `"d"`) {
		t.Fatal("JWKS leaks private key material")
	}

	tok, err := jwt.ParseSigned(iss.Token, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		t.Fatal(err)
	}
	if tok.Headers[0].KeyID != s.KID() || tok.Headers[0].ExtraHeaders["typ"] != "at+jwt" {
		t.Fatalf("header %+v", tok.Headers[0])
	}
	keys := set.Key(tok.Headers[0].KeyID)
	if len(keys) != 1 {
		t.Fatal("kid not in JWKS")
	}
	var std jwt.Claims
	var priv struct {
		Scope  string `json:"scope"`
		Rule   string `json:"rule"`
		SrcIss string `json:"src_iss"`
	}
	if err := tok.Claims(keys[0].Key, &std, &priv); err != nil {
		t.Fatal(err)
	}
	if err := std.ValidateWithLeeway(jwt.Expected{Issuer: "https://kb.test", AnyAudience: []string{"deployer"}, Time: now}, 0); err != nil {
		t.Fatal(err)
	}
	if priv.Scope != "a b" || priv.Rule != "r1" || priv.SrcIss != "https://gh" || std.ID != iss.ID {
		t.Fatalf("claims %+v %+v", std, priv)
	}
	if got := std.Expiry.Time().Sub(std.IssuedAt.Time()); got != 5*time.Minute {
		t.Fatalf("lifetime %s", got)
	}
}

func TestMintRejectsBadGrants(t *testing.T) {
	s, _ := newSigner(t, time.Now())
	ok := mint.Grant{Subject: "s", Audience: "a", Scopes: []string{"x"}, TTL: time.Minute}
	for name, mut := range map[string]func(*mint.Grant){
		"ttl over cap": func(g *mint.Grant) { g.TTL = 16 * time.Minute },
		"zero ttl":     func(g *mint.Grant) { g.TTL = 0 },
		"no subject":   func(g *mint.Grant) { g.Subject = "" },
		"no audience":  func(g *mint.Grant) { g.Audience = "" },
		"no scopes":    func(g *mint.Grant) { g.Scopes = nil },
	} {
		g := ok
		mut(&g)
		if _, err := s.Mint(g); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := s.Mint(ok); err != nil {
		t.Fatal(err)
	}
}

func TestUniqueJTI(t *testing.T) {
	s, _ := newSigner(t, time.Now())
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		iss, err := s.Mint(mint.Grant{Subject: "s", Audience: "a", Scopes: []string{"x"}, TTL: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		if seen[iss.ID] {
			t.Fatal("duplicate jti")
		}
		seen[iss.ID] = true
	}
}

func TestRotationPublishesPreviousKey(t *testing.T) {
	oldPub, _, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := newSigner(t, time.Now(), oldPub)
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(s.JWKS(), &set); err != nil {
		t.Fatal(err)
	}
	oldKID, _ := mint.KeyID(oldPub)
	if len(set.Keys) != 2 || len(set.Key(oldKID)) != 1 || len(set.Key(s.KID())) != 1 {
		t.Fatalf("JWKS %s", s.JWKS())
	}
}

func TestPEMRoundTripAndErrors(t *testing.T) {
	pemKey, _ := mint.GenerateKeyPEM()
	k, err := mint.ParsePrivateKeyPEM(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := mint.PublicKeyPEM(k.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := mint.ParsePublicKeyPEM(pubPEM)
	if err != nil || !pub.Equal(k.Public()) {
		t.Fatal("public key round trip failed")
	}
	if _, err := mint.ParsePrivateKeyPEM(pubPEM); err == nil {
		t.Fatal("public PEM accepted as private")
	}
	if _, err := mint.ParsePrivateKeyPEM([]byte("garbage")); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := mint.NewSigner("x", ed25519.PrivateKey{1, 2, 3}, nil, nil); err == nil {
		t.Fatal("short key accepted")
	}
}
