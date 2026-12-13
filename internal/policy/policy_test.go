package policy_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/utkarshlubal/keybroker/internal/policy"
)

const gh = "https://token.actions.githubusercontent.com"

const doc = `
rules:
  - name: deploy-payments-prod
    issuer: https://token.actions.githubusercontent.com
    match:
      repository: acme/payments
      ref: refs/heads/main
      environment: production
    scopes: [deploy:payments, artifacts:read]
    audiences: [deployer]
    ttl: 10m
    backend: mock
  - name: ci-read-artifacts
    issuer: https://token.actions.githubusercontent.com
    match:
      repository_owner: acme
      ref: [refs/heads/*, refs/tags/v*]
    scopes: [artifacts:read]
    audiences: [artifact-store, cache]
`

func load(t *testing.T, src string) *policy.Document {
	t.Helper()
	var d policy.Document
	if err := yaml.Unmarshal([]byte(src), &d); err != nil {
		t.Fatal(err)
	}
	if err := d.Validate(15 * time.Minute); err != nil {
		t.Fatal(err)
	}
	return &d
}

func claims(kv ...string) map[string]any {
	m := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

func TestEvaluate(t *testing.T) {
	d := load(t, doc)
	prod := claims("repository", "acme/payments", "repository_owner", "acme", "ref", "refs/heads/main", "environment", "production")

	cases := []struct {
		name       string
		req        policy.Request
		allow      bool
		rule       string
		scopes     []string
		audience   string
		ttl        time.Duration
		reasonHint string // substring expected in the explanation on deny
	}{
		{name: "prod deploy, all scopes", req: policy.Request{Issuer: gh, Claims: prod},
			allow: true, rule: "deploy-payments-prod", scopes: []string{"deploy:payments", "artifacts:read"}, audience: "deployer", ttl: 5 * time.Minute},
		{name: "prod deploy, subset of scopes, longer ttl is clamped", req: policy.Request{Issuer: gh, Claims: prod, Scopes: []string{"deploy:payments", "deploy:payments"}, TTL: time.Hour},
			allow: true, rule: "deploy-payments-prod", scopes: []string{"deploy:payments"}, audience: "deployer", ttl: 10 * time.Minute},
		{name: "wrong branch falls through to read-only rule", req: policy.Request{Issuer: gh, Claims: claims("repository", "acme/payments", "repository_owner", "acme", "ref", "refs/heads/dev", "environment", "production"), Audience: "cache"},
			allow: true, rule: "ci-read-artifacts", scopes: []string{"artifacts:read"}, audience: "cache", ttl: 5 * time.Minute},
		{name: "wrong branch asking for deploy is denied", req: policy.Request{Issuer: gh, Claims: claims("repository", "acme/payments", "repository_owner", "acme", "ref", "refs/heads/dev", "environment", "production"), Scopes: []string{"deploy:payments"}},
			reasonHint: `claim "ref"="refs/heads/dev" does not match`},
		{name: "glob does not cross slash", req: policy.Request{Issuer: gh, Claims: claims("repository_owner", "acme", "ref", "refs/heads/feature/x"), Audience: "cache"},
			reasonHint: `"refs/heads/feature/x" does not match`},
		{name: "tag pattern", req: policy.Request{Issuer: gh, Claims: claims("repository_owner", "acme", "ref", "refs/tags/v1.2.3"), Audience: "cache"},
			allow: true, rule: "ci-read-artifacts", scopes: []string{"artifacts:read"}, audience: "cache", ttl: 5 * time.Minute},
		{name: "ambiguous audience", req: policy.Request{Issuer: gh, Claims: claims("repository_owner", "acme", "ref", "refs/heads/main")},
			reasonHint: "must name one"},
		{name: "audience not allowed", req: policy.Request{Issuer: gh, Claims: prod, Audience: "billing"},
			reasonHint: `audience "billing" is not allowed`},
		{name: "scope not granted", req: policy.Request{Issuer: gh, Claims: prod, Scopes: []string{"admin"}},
			reasonHint: `scope "admin" is not granted`},
		{name: "other org", req: policy.Request{Issuer: gh, Claims: claims("repository", "evil/payments", "repository_owner", "evil", "ref", "refs/heads/main", "environment", "production")},
			reasonHint: `claim "repository"="evil/payments"`},
		{name: "missing claim", req: policy.Request{Issuer: gh, Claims: claims("repository", "acme/payments", "ref", "refs/heads/main")},
			reasonHint: `claim "environment" is missing`},
		{name: "non-string claim fails closed", req: policy.Request{Issuer: gh, Claims: map[string]any{"repository": []any{"acme/payments"}, "ref": "refs/heads/main", "environment": "production", "repository_owner": "acme"}, Audience: "deployer"},
			reasonHint: "is not a string"},
		{name: "other issuer", req: policy.Request{Issuer: "https://evil.test", Claims: prod},
			reasonHint: "issuer"},
		{name: "no claims at all", req: policy.Request{Issuer: gh},
			reasonHint: "missing"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dec := d.Evaluate(c.req, 5*time.Minute)
			if dec.Allow != c.allow {
				t.Fatalf("allow=%v want %v\n%s", dec.Allow, c.allow, dec)
			}
			if !c.allow {
				if dec.Reason != policy.ReasonNoMatchedRule {
					t.Errorf("reason %q", dec.Reason)
				}
				if dec.Scopes != nil || dec.Rule != "" {
					t.Errorf("deny leaked grant: %+v", dec)
				}
				if !strings.Contains(strings.Join(dec.Explanation, "\n"), c.reasonHint) {
					t.Errorf("explanation %q lacks %q", dec.Explanation, c.reasonHint)
				}
				if len(dec.Explanation) != len(d.Rules) {
					t.Errorf("want one explanation line per rule, got %d", len(dec.Explanation))
				}
				return
			}
			if dec.Rule != c.rule || dec.Audience != c.audience || dec.TTL != c.ttl || !slices.Equal(dec.Scopes, c.scopes) {
				t.Fatalf("got %s", dec)
			}
		})
	}
}

func TestEvaluateDoesNotAliasRuleScopes(t *testing.T) {
	d := load(t, doc)
	dec := d.Evaluate(policy.Request{Issuer: gh, Claims: claims("repository", "acme/payments", "ref", "refs/heads/main", "environment", "production")}, time.Minute)
	dec.Scopes[0] = "mutated"
	if d.Rules[0].Scopes[0] != "deploy:payments" {
		t.Fatal("decision aliases rule scopes")
	}
}

func TestValidate(t *testing.T) {
	cases := map[string]string{
		"no rules":        `rules: []`,
		"empty match":     "rules:\n- {name: a, issuer: x, match: {}, scopes: [s], audiences: [a]}",
		"no scopes":       "rules:\n- {name: a, issuer: x, match: {sub: y}, scopes: [], audiences: [a]}",
		"bad scope":       "rules:\n- {name: a, issuer: x, match: {sub: y}, scopes: [\"has space\"], audiences: [a]}",
		"no audiences":    "rules:\n- {name: a, issuer: x, match: {sub: y}, scopes: [s]}",
		"ttl too long":    "rules:\n- {name: a, issuer: x, match: {sub: y}, scopes: [s], audiences: [a], ttl: 1h}",
		"ttl negative":    "rules:\n- {name: a, issuer: x, match: {sub: y}, scopes: [s], audiences: [a], ttl: -1m}",
		"bad pattern":     "rules:\n- {name: a, issuer: x, match: {sub: \"[\"}, scopes: [s], audiences: [a]}",
		"empty pattern":   "rules:\n- {name: a, issuer: x, match: {sub: \"\"}, scopes: [s], audiences: [a]}",
		"duplicate names": "rules:\n- {name: a, issuer: x, match: {sub: y}, scopes: [s], audiences: [a]}\n- {name: a, issuer: x, match: {sub: y}, scopes: [s], audiences: [a]}",
		"missing name":    "rules:\n- {issuer: x, match: {sub: y}, scopes: [s], audiences: [a]}",
		"missing issuer":  "rules:\n- {name: a, match: {sub: y}, scopes: [s], audiences: [a]}",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			var d policy.Document
			if err := yaml.Unmarshal([]byte(src), &d); err != nil {
				return // a parse error is also a rejection
			}
			if err := d.Validate(15 * time.Minute); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestPatternsYAML(t *testing.T) {
	var d policy.Document
	err := yaml.Unmarshal([]byte("rules:\n- {name: a, issuer: x, match: {sub: {nested: map}}, scopes: [s], audiences: [a]}"), &d)
	if err == nil {
		t.Fatal("map pattern accepted")
	}
}

func TestDecisionString(t *testing.T) {
	d := load(t, doc)
	s := d.Evaluate(policy.Request{Issuer: gh}, time.Minute).String()
	if !strings.HasPrefix(s, "DENY reason=no_matching_rule") {
		t.Fatal(s)
	}
}
