// Package policy maps verified workload claims to the scopes keybroker may
// grant. It is deny-by-default: a request is allowed only if some rule
// matches every one of its conditions. Every decision carries an explanation
// so operators can see which rule matched or why each rule did not.
package policy

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Document is the "policy" section of the configuration file.
type Document struct {
	Rules []Rule `yaml:"rules"`
}

// Rule grants Scopes to tokens from Issuer whose claims satisfy Match.
type Rule struct {
	Name   string `yaml:"name"`
	Issuer string `yaml:"issuer"`
	// Match maps a claim name to one or more patterns. All claims must match
	// (AND); within one claim any pattern may match (OR). Patterns use
	// path.Match syntax, so "*" never crosses a "/" — "refs/heads/*" matches
	// "refs/heads/main" but not "refs/heads/feature/x".
	Match map[string]Patterns `yaml:"match"`
	// Scopes is the maximum set this rule can grant. Callers may request a
	// subset.
	Scopes []string `yaml:"scopes"`
	// Audiences the minted token may be issued for.
	Audiences []string `yaml:"audiences"`
	// TTL is the maximum lifetime of tokens minted under this rule.
	TTL string `yaml:"ttl"`
	// Backend optionally names a credential backend (e.g. "mock") that is
	// asked for a cloud credential on allow.
	Backend string `yaml:"backend"`

	ttl time.Duration
}

// Patterns is one string or a list of strings in YAML.
type Patterns []string

// UnmarshalYAML accepts either a scalar or a sequence of scalars.
func (p *Patterns) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		var s string
		if err := n.Decode(&s); err != nil {
			return err
		}
		*p = Patterns{s}
		return nil
	case yaml.SequenceNode:
		var l []string
		if err := n.Decode(&l); err != nil {
			return err
		}
		*p = l
		return nil
	default:
		return fmt.Errorf("line %d: pattern must be a string or list of strings", n.Line)
	}
}

// Validate checks the document and resolves rule TTLs. hardMax caps every
// rule's TTL.
func (d *Document) Validate(hardMax time.Duration) error {
	var errs []error
	if len(d.Rules) == 0 {
		errs = append(errs, errors.New("policy: at least one rule is required"))
	}
	names := map[string]bool{}
	for i := range d.Rules {
		r := &d.Rules[i]
		p := fmt.Sprintf("policy.rules[%d]", i)
		if r.Name == "" {
			errs = append(errs, fmt.Errorf("%s: name is required", p))
		} else if names[r.Name] {
			errs = append(errs, fmt.Errorf("%s: duplicate rule name %q", p, r.Name))
		}
		names[r.Name] = true
		if r.Issuer == "" {
			errs = append(errs, fmt.Errorf("%s: issuer is required", p))
		}
		if len(r.Match) == 0 {
			// A rule with no conditions would grant its scopes to every
			// token the issuer ever signs (for GitHub: every repository on
			// github.com). Refuse it outright.
			errs = append(errs, fmt.Errorf("%s: match must contain at least one claim condition", p))
		}
		for claim, pats := range r.Match {
			if claim == "" || len(pats) == 0 {
				errs = append(errs, fmt.Errorf("%s: empty claim name or pattern list", p))
			}
			for _, pat := range pats {
				if pat == "" {
					errs = append(errs, fmt.Errorf("%s: claim %q has an empty pattern", p, claim))
				}
				if _, err := path.Match(pat, ""); err != nil {
					errs = append(errs, fmt.Errorf("%s: claim %q: bad pattern %q", p, claim, pat))
				}
			}
		}
		if len(r.Scopes) == 0 {
			errs = append(errs, fmt.Errorf("%s: scopes must not be empty", p))
		}
		for _, s := range r.Scopes {
			if !validScope(s) {
				errs = append(errs, fmt.Errorf("%s: invalid scope %q", p, s))
			}
		}
		if len(r.Audiences) == 0 {
			errs = append(errs, fmt.Errorf("%s: audiences must not be empty", p))
		}
		r.ttl = hardMax
		if r.TTL != "" {
			t, err := time.ParseDuration(r.TTL)
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("%s: invalid ttl %q", p, r.TTL))
			case t <= 0 || t > hardMax:
				errs = append(errs, fmt.Errorf("%s: ttl %s must be in (0, %s]", p, t, hardMax))
			default:
				r.ttl = t
			}
		}
	}
	return errors.Join(errs...)
}

// validScope allows the RFC 6749 scope-token character set (printable ASCII
// except space, double quote and backslash).
func validScope(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// Request is the input to a policy decision. Claims must already be verified.
type Request struct {
	Issuer   string
	Claims   map[string]any
	Scopes   []string      // requested scopes; empty means "everything the rule grants"
	Audience string        // requested audience; may be empty if the rule has exactly one
	TTL      time.Duration // requested lifetime; 0 means default
}

// Decision is the result of Evaluate.
type Decision struct {
	Allow    bool
	Rule     string
	Scopes   []string
	Audience string
	TTL      time.Duration
	Backend  string
	// Reason is a short machine-readable code.
	Reason string
	// Explanation has one line per rule that was considered.
	Explanation []string
}

// Reason codes.
const (
	ReasonMatched       = "rule_matched"
	ReasonNoMatchedRule = "no_matching_rule"
)

// Evaluate returns the decision for req. Rules are tried in order and the
// first rule whose conditions all hold wins.
func (d *Document) Evaluate(req Request, defaultTTL time.Duration) Decision {
	var expl []string
	for i := range d.Rules {
		r := &d.Rules[i]
		why := r.mismatch(req)
		if why != "" {
			expl = append(expl, fmt.Sprintf("rule %q: %s", r.Name, why))
			continue
		}
		dec := Decision{
			Allow:    true,
			Rule:     r.Name,
			Backend:  r.Backend,
			Reason:   ReasonMatched,
			Audience: req.Audience,
		}
		if dec.Audience == "" {
			dec.Audience = r.Audiences[0]
		}
		if len(req.Scopes) == 0 {
			dec.Scopes = slices.Clone(r.Scopes)
		} else {
			dec.Scopes = dedupe(req.Scopes)
		}
		ttl := defaultTTL
		if req.TTL > 0 {
			ttl = req.TTL
		}
		dec.TTL = min(ttl, r.ttl)
		dec.Explanation = append(expl, fmt.Sprintf("rule %q: matched", r.Name))
		return dec
	}
	if len(d.Rules) == 0 {
		expl = append(expl, "no rules configured")
	}
	return Decision{Reason: ReasonNoMatchedRule, Explanation: expl}
}

// mismatch returns "" if the rule applies to req, or a human-readable reason.
func (r *Rule) mismatch(req Request) string {
	if r.Issuer != req.Issuer {
		return fmt.Sprintf("issuer %q is not %q", req.Issuer, r.Issuer)
	}
	claims := make([]string, 0, len(r.Match))
	for c := range r.Match {
		claims = append(claims, c)
	}
	sort.Strings(claims) // deterministic explanations
	for _, c := range claims {
		raw, ok := req.Claims[c]
		if !ok {
			return fmt.Sprintf("claim %q is missing", c)
		}
		v, ok := raw.(string)
		if !ok {
			// Only string claims are matched. Fail closed on anything else
			// rather than guessing at a string conversion.
			return fmt.Sprintf("claim %q is not a string", c)
		}
		if !matchAny(r.Match[c], v) {
			return fmt.Sprintf("claim %q=%q does not match %q", c, v, []string(r.Match[c]))
		}
	}
	for _, s := range req.Scopes {
		if !slices.Contains(r.Scopes, s) {
			return fmt.Sprintf("scope %q is not granted by this rule", s)
		}
	}
	if req.Audience != "" && !slices.Contains(r.Audiences, req.Audience) {
		return fmt.Sprintf("audience %q is not allowed by this rule", req.Audience)
	}
	if req.Audience == "" && len(r.Audiences) != 1 {
		return "rule allows several audiences; the request must name one"
	}
	return ""
}

func matchAny(pats Patterns, v string) bool {
	for _, p := range pats {
		if ok, err := path.Match(p, v); err == nil && ok {
			return true
		}
	}
	return false
}

func dedupe(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// String renders a decision for logs and the explain command.
func (d Decision) String() string {
	var b strings.Builder
	if d.Allow {
		fmt.Fprintf(&b, "ALLOW rule=%s scopes=%v audience=%s ttl=%s", d.Rule, d.Scopes, d.Audience, d.TTL)
	} else {
		fmt.Fprintf(&b, "DENY reason=%s", d.Reason)
	}
	for _, e := range d.Explanation {
		b.WriteString("\n  - ")
		b.WriteString(e)
	}
	return b.String()
}
