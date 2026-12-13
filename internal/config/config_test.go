package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/utkarshlubal/keybroker/internal/config"
)

func TestExampleConfigsLoad(t *testing.T) {
	for _, p := range []string{"../../examples/config.yaml", "../../examples/demo-config.yaml"} {
		c, err := config.Load(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if c.Broker.DefaultTTL.D() != 5*time.Minute || len(c.Policy.Rules) == 0 {
			t.Fatalf("%s: unexpected %+v", p, c.Broker)
		}
	}
}

const base = `
broker:
  issuer: https://kb.example.com
issuers:
  - issuer: https://idp.example.com
    jwks_url: https://idp.example.com/jwks
    audiences: [kb]
policy:
  rules:
    - name: r
      issuer: https://idp.example.com
      match: {sub: "x"}
      scopes: [s]
      audiences: [a]
`

func TestDefaults(t *testing.T) {
	c, err := config.Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Issuers[0].Algorithms; len(got) != 1 || got[0] != "RS256" {
		t.Fatalf("default algorithms %v", got)
	}
	if c.Broker.ClockSkew.D() != 30*time.Second || c.Broker.ReplayCacheSize == 0 {
		t.Fatalf("defaults not applied: %+v", c.Broker)
	}
}

func TestRejects(t *testing.T) {
	cases := []struct {
		name, old, new, want string
	}{
		{"HS256", "audiences: [kb]", "audiences: [kb]\n    algorithms: [HS256]", "not allowed"},
		{"alg none", "audiences: [kb]", "audiences: [kb]\n    algorithms: [none]", "not allowed"},
		{"http jwks on remote host", "https://idp.example.com/jwks", "http://idp.example.com/jwks", "http is only allowed"},
		{"http jwks remote even with flag", "jwks_url: https://idp.example.com/jwks", "jwks_url: http://idp.example.com/jwks\n    insecure_allow_http: true", "http is only allowed"},
		{"no audiences", "audiences: [kb]", "audiences: []", "audiences must not be empty"},
		{"unknown field", "issuer: https://kb.example.com", "issuer: https://kb.example.com\n  debug: true", "not found"},
		{"ttl over hard cap", "issuer: https://kb.example.com", "issuer: https://kb.example.com\n  default_ttl: 1h", "default_ttl"},
		{"skew too large", "issuer: https://kb.example.com", "issuer: https://kb.example.com\n  clock_skew: 10m", "clock_skew"},
		{"rule for unknown issuer", "      issuer: https://idp.example.com\n", "      issuer: https://other.example.com\n", "unconfigured issuer"},
		{"rule with empty match", `match: {sub: "x"}`, "match: {}", "at least one claim"},
		{"broker issuer not url", "issuer: https://kb.example.com", "issuer: kb", "absolute URL"},
		{"duplicate issuer", "policy:", "  - issuer: https://idp.example.com\n    jwks_url: https://idp.example.com/jwks\n    audiences: [kb]\npolicy:", "duplicate issuer"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := strings.Replace(base, c.old, c.new, 1)
			if src == base {
				t.Fatal("test did not modify the config")
			}
			_, err := config.Parse([]byte(src))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want error containing %q", err, c.want)
			}
		})
	}
}

func TestLoopbackHTTPAllowedWithFlag(t *testing.T) {
	src := strings.Replace(base, "jwks_url: https://idp.example.com/jwks", "jwks_url: http://127.0.0.1:9000/jwks\n    insecure_allow_http: true", 1)
	if _, err := config.Parse([]byte(src)); err != nil {
		t.Fatal(err)
	}
	src = strings.Replace(base, "jwks_url: https://idp.example.com/jwks", "jwks_url: http://127.0.0.1:9000/jwks", 1)
	if _, err := config.Parse([]byte(src)); err == nil {
		t.Fatal("loopback http accepted without insecure_allow_http")
	}
}
