package oidc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/utkarshlubal/keybroker/internal/oidc"
	"github.com/utkarshlubal/keybroker/internal/testissuer"
)

// countingServer serves iss's JWKS, counts hits, and can be switched to fail.
type countingServer struct {
	iss   *testissuer.Issuer
	hits  atomic.Int32
	fail  atomic.Bool
	srv   *httptest.Server
	clock time.Time
}

func newCounting(t *testing.T) (*countingServer, *oidc.KeySet) {
	t.Helper()
	iss, err := testissuer.New(issURL)
	if err != nil {
		t.Fatal(err)
	}
	cs := &countingServer{iss: iss, clock: t0}
	cs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.hits.Add(1)
		if cs.fail.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		iss.JWKSHandler().ServeHTTP(w, r)
	}))
	t.Cleanup(cs.srv.Close)
	ks := oidc.NewKeySet(cs.srv.URL, cs.srv.Client())
	ks.Now = func() time.Time { return cs.clock }
	return cs, ks
}

func TestKeySetCachesWithinTTL(t *testing.T) {
	cs, ks := newCounting(t)
	kid := cs.iss.Active().KID
	for i := 0; i < 5; i++ {
		if _, err := ks.Key(context.Background(), kid); err != nil {
			t.Fatal(err)
		}
	}
	if n := cs.hits.Load(); n != 1 {
		t.Fatalf("fetched %d times, want 1", n)
	}
	cs.clock = cs.clock.Add(11 * time.Minute) // past TTL
	if _, err := ks.Key(context.Background(), kid); err != nil {
		t.Fatal(err)
	}
	if n := cs.hits.Load(); n != 2 {
		t.Fatalf("fetched %d times after TTL, want 2", n)
	}
}

func TestKeySetUnknownKidRefreshIsRateLimited(t *testing.T) {
	cs, ks := newCounting(t)
	ctx := context.Background()
	if _, err := ks.Key(ctx, cs.iss.Active().KID); err != nil {
		t.Fatal(err)
	}
	// 1st unknown kid inside MinRefresh: no new fetch.
	for i := 0; i < 20; i++ {
		if _, err := ks.Key(ctx, "random-kid"); !errors.Is(err, oidc.ErrKeyNotFound) {
			t.Fatalf("got %v", err)
		}
	}
	if n := cs.hits.Load(); n != 1 {
		t.Fatalf("unknown kids caused %d fetches, want 1", n)
	}
	// After MinRefresh an unknown kid may trigger exactly one refresh.
	cs.clock = cs.clock.Add(31 * time.Second)
	_, _ = ks.Key(ctx, "random-kid")
	_, _ = ks.Key(ctx, "random-kid")
	if n := cs.hits.Load(); n != 2 {
		t.Fatalf("got %d fetches, want 2", n)
	}
}

func TestKeySetRotationAndRetirement(t *testing.T) {
	cs, ks := newCounting(t)
	ctx := context.Background()
	old := cs.iss.Active().KID
	if _, err := ks.Key(ctx, old); err != nil {
		t.Fatal(err)
	}
	k2, _ := cs.iss.Rotate()
	cs.clock = cs.clock.Add(time.Minute)
	if _, err := ks.Key(ctx, k2.KID); err != nil {
		t.Fatalf("new key not picked up: %v", err)
	}
	// Old key still published: still valid.
	if _, err := ks.Key(ctx, old); err != nil {
		t.Fatal(err)
	}
	// Issuer retires the old key; after TTL the cache must drop it.
	cs.iss.RetireAllButActive()
	cs.clock = cs.clock.Add(11 * time.Minute)
	if _, err := ks.Key(ctx, old); !errors.Is(err, oidc.ErrKeyNotFound) {
		t.Fatalf("retired key still accepted: %v", err)
	}
}

func TestKeySetOutageKeepsKnownKeys(t *testing.T) {
	cs, ks := newCounting(t)
	ctx := context.Background()
	kid := cs.iss.Active().KID
	if _, err := ks.Key(ctx, kid); err != nil {
		t.Fatal(err)
	}
	cs.fail.Store(true)
	cs.clock = cs.clock.Add(11 * time.Minute)
	if _, err := ks.Key(ctx, kid); err != nil {
		t.Fatalf("known key unusable during JWKS outage: %v", err)
	}
	cs.clock = cs.clock.Add(time.Minute) // past MinRefresh
	if _, err := ks.Key(ctx, "new-kid"); err == nil || !strings.Contains(err.Error(), "refresh failed") {
		t.Fatalf("want refresh failure surfaced, got %v", err)
	}
	// Past MaxStale even the known key must stop working (fail closed).
	cs.clock = cs.clock.Add(2 * time.Hour)
	if _, err := ks.Key(ctx, kid); !errors.Is(err, oidc.ErrKeyNotFound) {
		t.Fatalf("stale key still trusted: %v", err)
	}
}

func TestKeySetRefusesRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("redirect was followed")
	}))
	defer target.Close()
	redir := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer redir.Close()
	ks := oidc.NewKeySet(redir.URL, nil)
	if _, err := ks.Key(context.Background(), "k"); err == nil {
		t.Fatal("expected error")
	}
}

func TestKeySetRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":["` + strings.Repeat("a", 2<<20) + `"]}`))
	}))
	defer srv.Close()
	ks := oidc.NewKeySet(srv.URL, srv.Client())
	_, err := ks.Key(context.Background(), "k")
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
}

func jwkJSON(t *testing.T, k jose.JSONWebKey) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseJWKSFiltersUnsafeKeys(t *testing.T) {
	good, _ := rsa.GenerateKey(rand.Reader, 2048)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dup1, _ := rsa.GenerateKey(rand.Reader, 2048)

	keys := []json.RawMessage{
		jwkJSON(t, jose.JSONWebKey{Key: good.Public(), KeyID: "good", Use: "sig"}),
		jwkJSON(t, jose.JSONWebKey{Key: ec.Public(), KeyID: "ec"}),
		jwkJSON(t, jose.JSONWebKey{Key: small.Public(), KeyID: "small"}),
		jwkJSON(t, jose.JSONWebKey{Key: good.Public(), KeyID: ""}),
		jwkJSON(t, jose.JSONWebKey{Key: good.Public(), KeyID: "enc", Use: "enc"}),
		jwkJSON(t, jose.JSONWebKey{Key: good, KeyID: "private"}),
		jwkJSON(t, jose.JSONWebKey{Key: []byte("symmetric-secret"), KeyID: "oct"}),
		jwkJSON(t, jose.JSONWebKey{Key: dup1.Public(), KeyID: "dup"}),
		jwkJSON(t, jose.JSONWebKey{Key: good.Public(), KeyID: "dup"}),
		jwkJSON(t, jose.JSONWebKey{Key: ec.Public(), KeyID: "dup"}),
		json.RawMessage(`{"kty":"weird","kid":"weird"}`),
	}
	b, _ := json.Marshal(map[string]any{"keys": keys})
	got, err := oidc.ParseJWKS(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"good", "ec"} {
		if _, ok := got[want]; !ok {
			t.Errorf("key %q missing", want)
		}
	}
	for _, bad := range []string{"small", "", "enc", "private", "oct", "dup", "weird"} {
		if _, ok := got[bad]; ok {
			t.Errorf("unsafe key %q accepted", bad)
		}
	}
}

func TestParseJWKSEmpty(t *testing.T) {
	for _, in := range []string{`{"keys":[]}`, `{}`, `not json`} {
		if _, err := oidc.ParseJWKS([]byte(in)); err == nil {
			t.Errorf("%s: expected error", in)
		}
	}
}
