// Package config loads and validates the keybroker configuration file.
//
// A single YAML file describes three things:
//   - broker: how keybroker identifies itself in the tokens it mints
//   - issuers: which OIDC issuers are trusted to authenticate workloads
//   - policy: which verified claims map to which scopes (deny by default)
//
// Validation is strict: unknown fields are rejected and any setting that
// would weaken verification (symmetric algorithms, "none", plain-HTTP JWKS on
// a non-loopback host, TTLs above the hard cap) is a load-time error rather
// than a silent default.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/utkarshlubal/keybroker/internal/policy"
)

// HardMaxTTL is the absolute ceiling on the lifetime of any token keybroker
// mints. It is not configurable on purpose.
const HardMaxTTL = 15 * time.Minute

// MaxClockSkew bounds the configurable leeway for exp/nbf/iat checks.
const MaxClockSkew = 2 * time.Minute

// Config is the root of the configuration file.
type Config struct {
	Broker  Broker          `yaml:"broker"`
	Issuers []Issuer        `yaml:"issuers"`
	Policy  policy.Document `yaml:"policy"`
}

// Broker controls keybroker's own identity and server-wide limits.
type Broker struct {
	// Issuer is the "iss" claim placed in minted tokens, normally the public
	// URL of the service.
	Issuer string `yaml:"issuer"`
	// DefaultTTL is used when neither the request nor the rule set a TTL.
	DefaultTTL Duration `yaml:"default_ttl"`
	// ClockSkew is the leeway applied to inbound exp/nbf/iat.
	ClockSkew Duration `yaml:"clock_skew"`
	// MaxInboundTokenAge rejects inbound tokens whose exp-iat window is
	// longer than this, so a long-lived OIDC token cannot be laundered into
	// many short-lived ones.
	MaxInboundTokenAge Duration `yaml:"max_inbound_token_age"`
	// ExposeDenyReasons returns the policy explanation to callers on deny.
	// Off by default: the explanation describes policy structure, which is
	// useful for debugging but is information an attacker should not get.
	// The explanation is always written to the audit log.
	ExposeDenyReasons bool `yaml:"expose_deny_reasons"`
	// RateLimit is the per-subject token bucket.
	RateLimit RateLimit `yaml:"rate_limit"`
	// GlobalRateLimit is a coarse limit applied before token verification.
	GlobalRateLimit RateLimit `yaml:"global_rate_limit"`
	// ReplayCacheSize bounds the number of remembered inbound jti values.
	ReplayCacheSize int `yaml:"replay_cache_size"`
}

// RateLimit configures a token bucket.
type RateLimit struct {
	PerMinute float64 `yaml:"per_minute"`
	Burst     int     `yaml:"burst"`
}

// Issuer describes one trusted OIDC token issuer.
type Issuer struct {
	// Issuer must exactly equal the "iss" claim of accepted tokens.
	Issuer string `yaml:"issuer"`
	// JWKSURL is fetched directly; OIDC discovery is intentionally not used
	// so that the key location is pinned in reviewed configuration.
	JWKSURL string `yaml:"jwks_url"`
	// Audiences: an inbound token must carry at least one of these.
	Audiences []string `yaml:"audiences"`
	// Algorithms allowed for this issuer. Asymmetric only.
	Algorithms []string `yaml:"algorithms"`
	// InsecureAllowHTTP permits an http:// JWKS URL, but only for loopback
	// hosts. It exists for the local demo and tests.
	InsecureAllowHTTP bool `yaml:"insecure_allow_http"`
}

// Duration is a time.Duration that unmarshals from strings like "5m".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q: %w", n.Line, s, err)
	}
	*d = Duration(v)
	return nil
}

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// allowedAlgorithms is the closed set of inbound signature algorithms.
// HS* and "none" are deliberately absent.
var allowedAlgorithms = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"EdDSA": true,
}

// Load reads and validates the configuration at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes and validates configuration bytes.
func Parse(b []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	b := &c.Broker
	if b.DefaultTTL == 0 {
		b.DefaultTTL = Duration(5 * time.Minute)
	}
	if b.ClockSkew == 0 {
		b.ClockSkew = Duration(30 * time.Second)
	}
	if b.MaxInboundTokenAge == 0 {
		b.MaxInboundTokenAge = Duration(time.Hour)
	}
	if b.RateLimit.PerMinute == 0 {
		b.RateLimit = RateLimit{PerMinute: 30, Burst: 10}
	}
	if b.GlobalRateLimit.PerMinute == 0 {
		b.GlobalRateLimit = RateLimit{PerMinute: 3000, Burst: 200}
	}
	if b.ReplayCacheSize == 0 {
		b.ReplayCacheSize = 100_000
	}
	for i := range c.Issuers {
		if len(c.Issuers[i].Algorithms) == 0 {
			c.Issuers[i].Algorithms = []string{"RS256"}
		}
	}
}

func (c *Config) validate() error {
	var errs []error
	b := c.Broker
	if err := requireURL("broker.issuer", b.Issuer); err != nil {
		errs = append(errs, err)
	}
	if b.DefaultTTL.D() <= 0 || b.DefaultTTL.D() > HardMaxTTL {
		errs = append(errs, fmt.Errorf("broker.default_ttl must be in (0, %s]", HardMaxTTL))
	}
	if b.ClockSkew.D() < 0 || b.ClockSkew.D() > MaxClockSkew {
		errs = append(errs, fmt.Errorf("broker.clock_skew must be in [0, %s]", MaxClockSkew))
	}
	if b.MaxInboundTokenAge.D() <= 0 {
		errs = append(errs, errors.New("broker.max_inbound_token_age must be positive"))
	}
	if b.RateLimit.PerMinute < 0 || b.RateLimit.Burst < 1 {
		errs = append(errs, errors.New("broker.rate_limit needs per_minute >= 0 and burst >= 1"))
	}
	if b.GlobalRateLimit.PerMinute < 0 || b.GlobalRateLimit.Burst < 1 {
		errs = append(errs, errors.New("broker.global_rate_limit needs per_minute >= 0 and burst >= 1"))
	}
	if b.ReplayCacheSize < 1 {
		errs = append(errs, errors.New("broker.replay_cache_size must be >= 1"))
	}

	if len(c.Issuers) == 0 {
		errs = append(errs, errors.New("at least one issuer is required"))
	}
	seen := map[string]bool{}
	for i, is := range c.Issuers {
		p := fmt.Sprintf("issuers[%d]", i)
		if err := requireURL(p+".issuer", is.Issuer); err != nil {
			errs = append(errs, err)
		}
		if seen[is.Issuer] {
			errs = append(errs, fmt.Errorf("%s: duplicate issuer %q", p, is.Issuer))
		}
		seen[is.Issuer] = true
		if err := validateJWKSURL(p+".jwks_url", is.JWKSURL, is.InsecureAllowHTTP); err != nil {
			errs = append(errs, err)
		}
		if len(is.Audiences) == 0 {
			errs = append(errs, fmt.Errorf("%s.audiences must not be empty", p))
		}
		for _, a := range is.Audiences {
			if a == "" {
				errs = append(errs, fmt.Errorf("%s.audiences contains an empty value", p))
			}
		}
		for _, alg := range is.Algorithms {
			if !allowedAlgorithms[alg] {
				errs = append(errs, fmt.Errorf("%s.algorithms: %q is not allowed (asymmetric algorithms only)", p, alg))
			}
		}
	}

	if err := c.Policy.Validate(HardMaxTTL); err != nil {
		errs = append(errs, err)
	}
	for _, r := range c.Policy.Rules {
		if !seen[r.Issuer] {
			errs = append(errs, fmt.Errorf("policy rule %q references unconfigured issuer %q", r.Name, r.Issuer))
		}
	}
	return errors.Join(errs...)
}

// requireURL checks an identifier URL (not something keybroker fetches).
// http is tolerated only on loopback so the local demo can run without TLS.
func requireURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s must be an absolute URL", field)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopback(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("%s must use https", field)
}

func validateJWKSURL(field, raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s must be an absolute URL", field)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowHTTP && isLoopback(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("%s: http is only allowed with insecure_allow_http on a loopback host", field)
	default:
		return fmt.Errorf("%s: unsupported scheme %q", field, u.Scheme)
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
