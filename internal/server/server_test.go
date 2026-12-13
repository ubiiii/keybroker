package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/utkarshlubal/keybroker/internal/audit"
	"github.com/utkarshlubal/keybroker/internal/backend"
	"github.com/utkarshlubal/keybroker/internal/config"
	"github.com/utkarshlubal/keybroker/internal/mint"
	"github.com/utkarshlubal/keybroker/internal/oidc"
	"github.com/utkarshlubal/keybroker/internal/ratelimit"
	"github.com/utkarshlubal/keybroker/internal/replay"
	"github.com/utkarshlubal/keybroker/internal/server"
	"github.com/utkarshlubal/keybroker/internal/testissuer"
)

const (
	idpURL = "https://idp.test"
	kbURL  = "https://kb.test"
)

const cfgYAML = `
broker:
  issuer: https://kb.test
issuers:
  - issuer: https://idp.test
    jwks_url: https://idp.test/jwks
    audiences: [keybroker]
policy:
  rules:
    - name: deploy
      issuer: https://idp.test
      match: {repository: acme/payments, ref: refs/heads/main, environment: production}
      scopes: [deploy:payments, artifacts:read]
      audiences: [deployer]
      ttl: 10m
      backend: mock
    - name: read
      issuer: https://idp.test
      match: {repository_owner: acme}
      scopes: [artifacts:read]
      audiences: [artifact-store]
`

// syncBuffer is a goroutine-safe bytes.Buffer for capturing logs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type env struct {
	t      *testing.T
	iss    *testissuer.Issuer
	ts     *httptest.Server
	logs   *syncBuffer
	signer *mint.Signer
}

type opts struct {
	exposeDeny  bool
	subjectRate config.RateLimit
	globalRate  config.RateLimit
}

func newEnv(t *testing.T, o opts) *env {
	t.Helper()
	cfg, err := config.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatal(err)
	}
	iss, err := testissuer.New(idpURL)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(iss.JWKSHandler())
	t.Cleanup(jwksSrv.Close)
	v, err := oidc.NewVerifier([]*oidc.Issuer{{
		Issuer: idpURL, Audiences: []string{"keybroker"},
		Algorithms: []jose.SignatureAlgorithm{jose.RS256},
		Keys:       oidc.NewKeySet(jwksSrv.URL, jwksSrv.Client()),
	}}, oidc.Options{ClockSkew: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	pemKey, _ := mint.GenerateKeyPEM()
	key, _ := mint.ParsePrivateKeyPEM(pemKey)
	signer, err := mint.NewSigner(kbURL, key, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.subjectRate.Burst == 0 {
		o.subjectRate = config.RateLimit{PerMinute: 60, Burst: 100}
	}
	if o.globalRate.Burst == 0 {
		o.globalRate = config.RateLimit{PerMinute: 6000, Burst: 1000}
	}
	logs := &syncBuffer{}
	lg := audit.NewLogger(logs)
	srv := server.New(server.Deps{
		Verifier:          v,
		Policy:            &cfg.Policy,
		Signer:            signer,
		Replay:            replay.New(1000, nil),
		SubjectLimiter:    ratelimit.New(o.subjectRate.PerMinute, o.subjectRate.Burst, 1000, nil),
		GlobalLimiter:     ratelimit.New(o.globalRate.PerMinute, o.globalRate.Burst, 1, nil),
		Backends:          backend.Registry{"mock": backend.Mock{}},
		Audit:             audit.New(lg),
		Log:               lg,
		DefaultTTL:        5 * time.Minute,
		ClockSkew:         30 * time.Second,
		ExposeDenyReasons: o.exposeDeny,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &env{t: t, iss: iss, ts: ts, logs: logs, signer: signer}
}

func (e *env) token(repo, ref, envName string, mut ...func(map[string]any)) string {
	e.t.Helper()
	c := e.iss.GitHubClaims("keybroker", repo, ref, envName, time.Now())
	for _, m := range mut {
		m(c)
	}
	tok, err := e.iss.Sign(c)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *env) post(body any) (*http.Response, map[string]any) {
	e.t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case string:
		r = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		r = bytes.NewReader(j)
	}
	resp, err := http.Post(e.ts.URL+"/v1/token", "application/json", r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp, m
}

func TestTokenExchange(t *testing.T) {
	e := newEnv(t, opts{})
	prod := func() string { return e.token("acme/payments", "refs/heads/main", "production") }

	cases := []struct {
		name       string
		body       func() any
		wantStatus int
		wantErr    string
		check      func(t *testing.T, m map[string]any)
	}{
		{"allow prod deploy", func() any { return server.TokenRequest{SubjectToken: prod(), Scopes: []string{"deploy:payments"}} },
			200, "", func(t *testing.T, m map[string]any) {
				if m["scope"] != "deploy:payments" || m["audience"] != "deployer" || m["rule"] != "deploy" || m["token_type"] != "Bearer" {
					t.Fatalf("%v", m)
				}
				if m["expires_in"].(float64) != 300 {
					t.Fatalf("expires_in %v", m["expires_in"])
				}
				cc := m["cloud_credential"].(map[string]any)
				if !strings.HasPrefix(cc["token"].(string), "mock.") {
					t.Fatalf("cloud credential %v", cc)
				}
			}},
		{"allow with ttl request clamped to rule", func() any {
			return server.TokenRequest{SubjectToken: prod(), TTLSeconds: 900}
		}, 200, "", func(t *testing.T, m map[string]any) {
			if m["expires_in"].(float64) != 600 {
				t.Fatalf("expires_in %v, want rule cap 600", m["expires_in"])
			}
		}},
		{"read-only rule for other branch", func() any {
			return server.TokenRequest{SubjectToken: e.token("acme/web", "refs/heads/dev", "")}
		}, 200, "", nil},
		{"deny deploy from branch", func() any {
			return server.TokenRequest{SubjectToken: e.token("acme/payments", "refs/heads/dev", "production"), Scopes: []string{"deploy:payments"}}
		}, 403, "access_denied", func(t *testing.T, m map[string]any) {
			if _, ok := m["explanation"]; ok {
				t.Fatal("explanation exposed while expose_deny_reasons=false")
			}
		}},
		{"deny other org", func() any {
			return server.TokenRequest{SubjectToken: e.token("evil/payments", "refs/heads/main", "production")}
		},
			403, "access_denied", nil},
		{"expired token", func() any {
			return server.TokenRequest{SubjectToken: e.token("acme/payments", "refs/heads/main", "production", func(c map[string]any) {
				c["exp"] = time.Now().Add(-time.Hour).Unix()
				c["iat"] = time.Now().Add(-2 * time.Hour).Unix()
			})}
		}, 401, "invalid_token", func(t *testing.T, m map[string]any) {
			if strings.Contains(fmt.Sprint(m), "expired") {
				t.Fatal("verification detail leaked to caller")
			}
		}},
		{"wrong audience", func() any {
			return server.TokenRequest{SubjectToken: e.token("acme/payments", "refs/heads/main", "production", func(c map[string]any) { c["aud"] = "other" })}
		}, 401, "invalid_token", nil},
		{"garbage token", func() any { return server.TokenRequest{SubjectToken: "abc"} }, 401, "invalid_token", nil},
		{"missing token", func() any { return server.TokenRequest{} }, 400, "invalid_request", nil},
		{"unknown field", func() any { return `{"subject_token":"x","admin":true}` }, 400, "invalid_request", nil},
		{"trailing data", func() any { return `{"subject_token":"x"}{"subject_token":"y"}` }, 400, "invalid_request", nil},
		{"negative ttl", func() any { return server.TokenRequest{SubjectToken: "x", TTLSeconds: -1} }, 400, "invalid_request", nil},
		{"ttl above cap", func() any { return server.TokenRequest{SubjectToken: "x", TTLSeconds: 3600} }, 400, "invalid_request", nil},
		{"too many scopes", func() any {
			s := make([]string, 33)
			for i := range s {
				s[i] = fmt.Sprint("s", i)
			}
			return server.TokenRequest{SubjectToken: "x", Scopes: s}
		}, 400, "invalid_request", nil},
		{"body too large", func() any { return `{"subject_token":"` + strings.Repeat("a", 70<<10) + `"}` }, 400, "invalid_request", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, m := e.post(c.body())
			if resp.StatusCode != c.wantStatus {
				t.Fatalf("status %d want %d: %v", resp.StatusCode, c.wantStatus, m)
			}
			if c.wantErr != "" && m["error"] != c.wantErr {
				t.Fatalf("error %v want %s", m["error"], c.wantErr)
			}
			if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Request-Id") == "" {
				t.Fatalf("missing headers: %v", resp.Header)
			}
			if c.check != nil {
				c.check(t, m)
			}
		})
	}
}

func TestMintedTokenVerifiesWithPublishedJWKS(t *testing.T) {
	e := newEnv(t, opts{})
	_, m := e.post(server.TokenRequest{SubjectToken: e.token("acme/payments", "refs/heads/main", "production")})
	access, _ := m["access_token"].(string)
	if access == "" {
		t.Fatalf("no token: %v", m)
	}
	resp, err := http.Get(e.ts.URL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.ParseSigned(access, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		t.Fatal(err)
	}
	keys := set.Key(tok.Headers[0].KeyID)
	if len(keys) != 1 {
		t.Fatal("minted kid not published")
	}
	var c jwt.Claims
	if err := tok.Claims(keys[0].Key, &c); err != nil {
		t.Fatal(err)
	}
	if err := c.ValidateWithLeeway(jwt.Expected{Issuer: kbURL, AnyAudience: []string{"deployer"}}, 0); err != nil {
		t.Fatal(err)
	}
	if c.Subject != "repo:acme/payments:environment:production" {
		t.Fatalf("sub %q", c.Subject)
	}
}

func TestReplayRejected(t *testing.T) {
	e := newEnv(t, opts{})
	tok := e.token("acme/payments", "refs/heads/main", "production")
	if resp, m := e.post(server.TokenRequest{SubjectToken: tok}); resp.StatusCode != 200 {
		t.Fatalf("first use: %d %v", resp.StatusCode, m)
	}
	resp, m := e.post(server.TokenRequest{SubjectToken: tok})
	if resp.StatusCode != 401 || !strings.Contains(m["error_description"].(string), "already been used") {
		t.Fatalf("replay: %d %v", resp.StatusCode, m)
	}
	if !strings.Contains(e.logs.String(), `"reason":"replay"`) {
		t.Fatal("replay not audited")
	}
}

func TestConcurrentReplayOnlyOneSucceeds(t *testing.T) {
	e := newEnv(t, opts{})
	tok := e.token("acme/payments", "refs/heads/main", "production")
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, _ := json.Marshal(server.TokenRequest{SubjectToken: tok})
			resp, err := http.Post(e.ts.URL+"/v1/token", "application/json", bytes.NewReader(b))
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			if resp.StatusCode == 200 {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d concurrent exchanges of one token succeeded", ok)
	}
}

func TestSubjectRateLimit(t *testing.T) {
	e := newEnv(t, opts{subjectRate: config.RateLimit{PerMinute: 1, Burst: 2}})
	for i := 0; i < 2; i++ {
		if resp, m := e.post(server.TokenRequest{SubjectToken: e.token("acme/payments", "refs/heads/main", "production")}); resp.StatusCode != 200 {
			t.Fatalf("request %d: %d %v", i, resp.StatusCode, m)
		}
	}
	resp, _ := e.post(server.TokenRequest{SubjectToken: e.token("acme/payments", "refs/heads/main", "production")})
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("got %d, want 429 with Retry-After", resp.StatusCode)
	}
	// A different subject has its own budget.
	if resp, m := e.post(server.TokenRequest{SubjectToken: e.token("acme/web", "refs/heads/main", "")}); resp.StatusCode != 200 {
		t.Fatalf("other subject: %d %v", resp.StatusCode, m)
	}
}

func TestGlobalRateLimitBeforeVerification(t *testing.T) {
	e := newEnv(t, opts{globalRate: config.RateLimit{PerMinute: 1, Burst: 1}})
	e.post(server.TokenRequest{SubjectToken: "garbage"})
	resp, _ := e.post(server.TokenRequest{SubjectToken: "garbage"})
	if resp.StatusCode != 429 {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestExposeDenyReasons(t *testing.T) {
	e := newEnv(t, opts{exposeDeny: true})
	_, m := e.post(server.TokenRequest{SubjectToken: e.token("acme/payments", "refs/heads/dev", "production"), Scopes: []string{"deploy:payments"}})
	ex, _ := m["explanation"].([]any)
	if len(ex) != 2 || !strings.Contains(fmt.Sprint(ex), `"refs/heads/dev" does not match`) {
		t.Fatalf("explanation %v", m)
	}
}

func TestContentTypeEnforced(t *testing.T) {
	e := newEnv(t, opts{})
	resp, err := http.Post(e.ts.URL+"/v1/token", "application/x-www-form-urlencoded", strings.NewReader("subject_token=x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestMethodsAndHealth(t *testing.T) {
	e := newEnv(t, opts{})
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/healthz", 200},
		{"GET", "/.well-known/jwks.json", 200},
		{"GET", "/v1/token", 405},
		{"POST", "/healthz", 405},
		{"GET", "/nope", 404},
	} {
		req, _ := http.NewRequestWithContext(context.Background(), c.method, e.ts.URL+c.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s: %d want %d", c.method, c.path, resp.StatusCode, c.want)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s: missing nosniff", c.method, c.path)
		}
	}
}

func TestAuditLogNeverContainsTokens(t *testing.T) {
	e := newEnv(t, opts{exposeDeny: true})
	in := e.token("acme/payments", "refs/heads/main", "production")
	_, m := e.post(server.TokenRequest{SubjectToken: in})
	out, _ := m["access_token"].(string)
	cred, _ := m["cloud_credential"].(map[string]any)
	// Also a denied and a malformed request.
	e.post(server.TokenRequest{SubjectToken: e.token("evil/x", "refs/heads/main", "")})
	e.post(server.TokenRequest{SubjectToken: in + "tampered"})

	logs := e.logs.String()
	if out == "" || cred == nil {
		t.Fatalf("setup failed: %v", m)
	}
	for name, secret := range map[string]string{
		"inbound token":    in,
		"inbound sig":      in[strings.LastIndex(in, ".")+1:],
		"minted token":     out,
		"minted sig":       out[strings.LastIndex(out, ".")+1:],
		"cloud credential": cred["token"].(string),
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("%s found in audit log", name)
		}
	}
	lines := strings.Split(strings.TrimSpace(logs), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 audit records, got %d:\n%s", len(lines), logs)
	}
	for _, l := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatalf("non-JSON log line: %s", l)
		}
		if rec["event"] != "token_exchange" || rec["decision"] == nil || rec["reason"] == nil {
			t.Fatalf("incomplete record: %s", l)
		}
	}
}

func TestHTTPServerTimeouts(t *testing.T) {
	srv := server.New(server.Deps{}).HTTPServer(":0")
	if srv.ReadHeaderTimeout == 0 || srv.ReadTimeout == 0 || srv.WriteTimeout == 0 || srv.IdleTimeout == 0 || srv.MaxHeaderBytes == 0 {
		t.Fatalf("missing timeouts: %+v", srv)
	}
}
