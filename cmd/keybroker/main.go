// Command keybroker is a short-lived credential broker.
//
//	keybroker serve   -config config.yaml -signing-key key.pem
//	keybroker explain -config config.yaml -claims claims.json [-scopes a,b] [-audience x]
//	keybroker genkey  -out key.pem [-pub key.pub.pem]
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/utkarshlubal/keybroker/internal/audit"
	"github.com/utkarshlubal/keybroker/internal/backend"
	"github.com/utkarshlubal/keybroker/internal/config"
	"github.com/utkarshlubal/keybroker/internal/mint"
	"github.com/utkarshlubal/keybroker/internal/oidc"
	"github.com/utkarshlubal/keybroker/internal/policy"
	"github.com/utkarshlubal/keybroker/internal/ratelimit"
	"github.com/utkarshlubal/keybroker/internal/replay"
	"github.com/utkarshlubal/keybroker/internal/server"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "explain":
		var allowed bool
		allowed, err = explain(os.Args[2:])
		if err == nil && !allowed {
			os.Exit(1)
		}
	case "genkey":
		err = genkey(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "keybroker:", err)
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: keybroker <command> [flags]

commands:
  serve     run the HTTP service
  explain   evaluate the policy against a claims JSON file, offline
  genkey    generate an Ed25519 signing key (PKCS#8 PEM)`)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	defaultAddr := ":8080"
	if p := os.Getenv("PORT"); p != "" { // Cloud Run convention
		defaultAddr = ":" + p
	}
	addr := fs.String("addr", envOr("KEYBROKER_ADDR", defaultAddr), "listen address")
	cfgPath := fs.String("config", envOr("KEYBROKER_CONFIG", "/etc/keybroker/config.yaml"), "config file")
	keyPath := fs.String("signing-key", os.Getenv("KEYBROKER_SIGNING_KEY_FILE"), "Ed25519 PKCS#8 PEM signing key file")
	prevKeys := fs.String("previous-public-keys", os.Getenv("KEYBROKER_PREVIOUS_PUBLIC_KEYS"), "comma-separated PEM public keys still published in the JWKS")
	devKey := fs.Bool("dev-ephemeral-key", false, "generate a throwaway signing key at startup (local development only)")
	_ = fs.Parse(args)

	log := audit.NewLogger(os.Stdout)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	signer, err := loadSigner(cfg.Broker.Issuer, *keyPath, *prevKeys, *devKey, log)
	if err != nil {
		return err
	}
	verifier, err := buildVerifier(cfg)
	if err != nil {
		return err
	}
	backends := backend.Registry{"mock": backend.Mock{}}
	for _, r := range cfg.Policy.Rules {
		if r.Backend != "" {
			if _, err := backends.Get(r.Backend); err != nil {
				return fmt.Errorf("policy rule %q: %w", r.Name, err)
			}
		}
	}

	rc := replay.New(cfg.Broker.ReplayCacheSize, nil)
	srv := server.New(server.Deps{
		Verifier:          verifier,
		Policy:            &cfg.Policy,
		Signer:            signer,
		Replay:            rc,
		SubjectLimiter:    ratelimit.New(cfg.Broker.RateLimit.PerMinute, cfg.Broker.RateLimit.Burst, 100_000, nil),
		GlobalLimiter:     ratelimit.New(cfg.Broker.GlobalRateLimit.PerMinute, cfg.Broker.GlobalRateLimit.Burst, 1, nil),
		Backends:          backends,
		Audit:             audit.New(log),
		Log:               log,
		DefaultTTL:        cfg.Broker.DefaultTTL.D(),
		ClockSkew:         cfg.Broker.ClockSkew.D(),
		ExposeDenyReasons: cfg.Broker.ExposeDenyReasons,
	})
	hs := srv.HTTPServer(*addr)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rc.Sweep()
			}
		}
	}()

	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", *addr, "issuer", cfg.Broker.Issuer, "kid", signer.KID(), "rules", len(cfg.Policy.Rules))
		errc <- hs.ListenAndServe()
	}()

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
	}
	// Graceful shutdown: stop accepting, let in-flight requests finish.
	// Cloud Run gives 10s after SIGTERM.
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return hs.Shutdown(sctx)
}

func loadSigner(issuer, keyPath, prev string, dev bool, log *slog.Logger) (*mint.Signer, error) {
	var pemBytes []byte
	switch {
	case keyPath != "" && dev:
		return nil, errors.New("use either -signing-key or -dev-ephemeral-key, not both")
	case keyPath != "":
		b, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("signing key: %w", err)
		}
		pemBytes = b
	case dev:
		log.Warn("using an ephemeral signing key; tokens will not verify after restart")
		b, err := mint.GenerateKeyPEM()
		if err != nil {
			return nil, err
		}
		pemBytes = b
	default:
		return nil, errors.New("no signing key: set -signing-key / KEYBROKER_SIGNING_KEY_FILE")
	}
	key, err := mint.ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	var previous []ed25519.PublicKey
	for _, p := range strings.Split(prev, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("previous public key: %w", err)
		}
		pk, err := mint.ParsePublicKeyPEM(b)
		if err != nil {
			return nil, fmt.Errorf("previous public key %s: %w", p, err)
		}
		previous = append(previous, pk)
	}
	return mint.NewSigner(issuer, key, previous, nil)
}

func buildVerifier(cfg *config.Config) (*oidc.Verifier, error) {
	var issuers []*oidc.Issuer
	for _, ic := range cfg.Issuers {
		algs := make([]jose.SignatureAlgorithm, 0, len(ic.Algorithms))
		for _, a := range ic.Algorithms {
			algs = append(algs, jose.SignatureAlgorithm(a))
		}
		issuers = append(issuers, &oidc.Issuer{
			Issuer:     ic.Issuer,
			Audiences:  ic.Audiences,
			Algorithms: algs,
			Keys:       oidc.NewKeySet(ic.JWKSURL, nil),
		})
	}
	return oidc.NewVerifier(issuers, oidc.Options{
		ClockSkew:   cfg.Broker.ClockSkew.D(),
		MaxLifetime: cfg.Broker.MaxInboundTokenAge.D(),
	})
}

// explain evaluates policy offline. Claims are NOT verified: this is a tool
// for policy authors, not an authentication path.
func explain(args []string) (bool, error) {
	fs := flag.NewFlagSet("explain", flag.ExitOnError)
	cfgPath := fs.String("config", "config.yaml", "config file")
	claimsPath := fs.String("claims", "", "JSON file with the token's claims (payload only, not a token)")
	scopes := fs.String("scopes", "", "comma-separated requested scopes")
	aud := fs.String("audience", "", "requested audience")
	_ = fs.Parse(args)
	if *claimsPath == "" {
		return false, errors.New("-claims is required")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(*claimsPath)
	if err != nil {
		return false, err
	}
	var claims map[string]any
	if err := json.Unmarshal(b, &claims); err != nil {
		return false, fmt.Errorf("claims: %w", err)
	}
	iss, _ := claims["iss"].(string)
	var req []string
	for _, s := range strings.Split(*scopes, ",") {
		if s = strings.TrimSpace(s); s != "" {
			req = append(req, s)
		}
	}
	dec := cfg.Policy.Evaluate(policy.Request{Issuer: iss, Claims: claims, Scopes: req, Audience: *aud}, cfg.Broker.DefaultTTL.D())
	fmt.Println(dec.String())
	return dec.Allow, nil
}

func genkey(args []string) error {
	fs := flag.NewFlagSet("genkey", flag.ExitOnError)
	out := fs.String("out", "", "private key output path (created with mode 0600; must not exist)")
	pub := fs.String("pub", "", "optional public key output path")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	b, err := mint.GenerateKeyPEM()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if *pub != "" {
		k, err := mint.ParsePrivateKeyPEM(b)
		if err != nil {
			return err
		}
		pb, err := mint.PublicKeyPEM(k.Public().(ed25519.PublicKey))
		if err != nil {
			return err
		}
		if err := os.WriteFile(*pub, pb, 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintln(os.Stderr, "wrote", *out)
	return nil
}
