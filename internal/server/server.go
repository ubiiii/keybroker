// Package server exposes keybroker over HTTP.
//
//	POST /v1/token                 exchange an OIDC token for a scoped token
//	GET  /.well-known/jwks.json    public keys for verifying minted tokens
//	GET  /healthz                  liveness
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/utkarshlubal/keybroker/internal/audit"
	"github.com/utkarshlubal/keybroker/internal/backend"
	"github.com/utkarshlubal/keybroker/internal/mint"
	"github.com/utkarshlubal/keybroker/internal/oidc"
	"github.com/utkarshlubal/keybroker/internal/policy"
	"github.com/utkarshlubal/keybroker/internal/ratelimit"
	"github.com/utkarshlubal/keybroker/internal/replay"
)

const (
	maxBodyBytes       = 64 << 10
	maxRequestedScopes = 32
)

// Deps are the collaborators of a Server.
type Deps struct {
	Verifier          *oidc.Verifier
	Policy            *policy.Document
	Signer            *mint.Signer
	Replay            *replay.Cache
	SubjectLimiter    *ratelimit.Limiter
	GlobalLimiter     *ratelimit.Limiter
	Backends          backend.Registry
	Audit             *audit.Logger
	Log               *slog.Logger
	DefaultTTL        time.Duration
	ClockSkew         time.Duration
	ExposeDenyReasons bool
	Now               func() time.Time
}

// Server handles requests.
type Server struct{ d Deps }

// New returns a Server.
func New(d Deps) *Server {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &Server{d: d}
}

// Handler returns the HTTP routes wrapped in common middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/token", s.handleToken)
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	return securityHeaders(mux)
}

// HTTPServer returns an http.Server with conservative timeouts. Slowloris-
// style clients are cut off by ReadHeaderTimeout/ReadTimeout.
func (s *Server) HTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.d.Log.Handler(), slog.LevelWarn),
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// TokenRequest is the body of POST /v1/token. It is modelled loosely on
// RFC 8693 token exchange, but uses JSON.
type TokenRequest struct {
	SubjectToken string   `json:"subject_token"`
	Scopes       []string `json:"scopes,omitempty"`
	Audience     string   `json:"audience,omitempty"`
	TTLSeconds   int      `json:"ttl_seconds,omitempty"`
}

// TokenResponse is a successful exchange.
type TokenResponse struct {
	AccessToken     string              `json:"access_token"`
	TokenType       string              `json:"token_type"`
	ExpiresIn       int64               `json:"expires_in"`
	Scope           string              `json:"scope"`
	Audience        string              `json:"audience"`
	Rule            string              `json:"rule"`
	CloudCredential *backend.Credential `json:"cloud_credential,omitempty"`
}

// ErrorResponse follows the OAuth 2.0 error shape.
type ErrorResponse struct {
	Error       string   `json:"error"`
	Description string   `json:"error_description,omitempty"`
	Explanation []string `json:"explanation,omitempty"`
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	start := s.d.Now()
	reqID, _ := mint.RandomID()
	w.Header().Set("X-Request-Id", reqID)
	w.Header().Set("Cache-Control", "no-store")
	ev := audit.Event{RequestID: reqID, RemoteAddr: r.RemoteAddr, Decision: "deny"}
	defer func() {
		ev.Latency = s.d.Now().Sub(start)
		s.d.Audit.Log(r.Context(), ev)
	}()

	// 1. Coarse global limit before doing any crypto.
	if ok, retry := s.d.GlobalLimiter.Allow("global"); !ok {
		ev.Reason = "global_rate_limited"
		s.tooMany(w, retry)
		return
	}

	// 2. Parse the request strictly.
	req, err := decodeTokenRequest(w, r)
	if err != nil {
		ev.Reason, ev.Detail = "invalid_request", err.Error()
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "invalid_request", Description: err.Error()})
		return
	}

	// 3. Authenticate the workload.
	claims, err := s.d.Verifier.Verify(r.Context(), req.SubjectToken)
	if err != nil {
		ev.Reason, ev.Detail = oidc.Reason(err), err.Error()
		// The caller gets a generic message; detail is in the audit log.
		writeJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "invalid_token", Description: "subject_token failed verification"})
		return
	}
	ev.Issuer, ev.Subject, ev.InboundJTI = claims.Issuer, claims.Subject, claims.ID

	// 4. Per-subject rate limit (subject is now authenticated, so it cannot
	// be spoofed to exhaust someone else's budget).
	if ok, retry := s.d.SubjectLimiter.Allow(claims.Issuer + "\x00" + claims.Subject); !ok {
		ev.Reason = "rate_limited"
		s.tooMany(w, retry)
		return
	}

	// 5. Replay protection: each inbound token may be exchanged once. The
	// entry lives until the verifier would reject the token anyway.
	switch err := s.d.Replay.CheckAndStore(replay.Key(claims.Issuer, claims.ID), claims.Expiry.Add(s.d.ClockSkew)); {
	case errors.Is(err, replay.ErrReplay):
		ev.Reason = "replay"
		writeJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "invalid_token", Description: "subject_token has already been used"})
		return
	case err != nil:
		ev.Reason, ev.Detail = "replay_cache_unavailable", err.Error()
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{Error: "temporarily_unavailable"})
		return
	}

	// 6. Policy.
	dec := s.d.Policy.Evaluate(policy.Request{
		Issuer:   claims.Issuer,
		Claims:   claims.All,
		Scopes:   req.Scopes,
		Audience: req.Audience,
		TTL:      time.Duration(req.TTLSeconds) * time.Second,
	}, s.d.DefaultTTL)
	ev.Explanation = dec.Explanation
	if !dec.Allow {
		ev.Reason = dec.Reason
		resp := ErrorResponse{Error: "access_denied", Description: "no policy rule allows this request"}
		if s.d.ExposeDenyReasons {
			resp.Explanation = dec.Explanation
		}
		writeJSON(w, http.StatusForbidden, resp)
		return
	}
	ev.Rule, ev.Scopes, ev.Audience, ev.TTL = dec.Rule, dec.Scopes, dec.Audience, dec.TTL

	// 7. Mint.
	issued, err := s.d.Signer.Mint(mint.Grant{
		Subject:      claims.Subject,
		SourceIssuer: claims.Issuer,
		Audience:     dec.Audience,
		Scopes:       dec.Scopes,
		Rule:         dec.Rule,
		TTL:          dec.TTL,
	})
	if err != nil {
		ev.Reason, ev.Detail = "mint_error", err.Error()
		s.d.Log.Error("mint failed", "err", err, "request_id", reqID)
		writeJSON(w, http.StatusInternalServerError, ErrorResponse{Error: "server_error"})
		return
	}
	resp := TokenResponse{
		AccessToken: issued.Token,
		TokenType:   "Bearer",
		ExpiresIn:   int64(issued.ExpiresAt.Sub(issued.IssuedAt).Seconds()),
		Scope:       strings.Join(dec.Scopes, " "),
		Audience:    dec.Audience,
		Rule:        dec.Rule,
	}

	// 8. Optional cloud credential.
	if dec.Backend != "" {
		ev.Backend = dec.Backend
		cred, err := s.exchange(r.Context(), dec, claims.Subject)
		if err != nil {
			ev.Reason, ev.Detail = "backend_error", err.Error()
			writeJSON(w, http.StatusBadGateway, ErrorResponse{Error: "server_error", Description: "credential backend failed"})
			return
		}
		resp.CloudCredential = cred
	}

	ev.Decision, ev.Reason, ev.IssuedJTI = "allow", dec.Reason, issued.ID
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) exchange(ctx context.Context, dec policy.Decision, sub string) (*backend.Credential, error) {
	be, err := s.d.Backends.Get(dec.Backend)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return be.Exchange(ctx, backend.Grant{Subject: sub, Rule: dec.Rule, Scopes: dec.Scopes, Audience: dec.Audience, TTL: dec.TTL})
}

func decodeTokenRequest(w http.ResponseWriter, r *http.Request) (*TokenRequest, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return nil, errors.New("content type must be application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req TokenRequest
	if err := dec.Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, errors.New("request body too large")
		}
		return nil, errors.New("request body is not valid JSON for this endpoint")
	}
	if dec.More() {
		return nil, errors.New("request body must contain a single JSON object")
	}
	if req.SubjectToken == "" {
		return nil, errors.New("subject_token is required")
	}
	if len(req.Scopes) > maxRequestedScopes {
		return nil, fmt.Errorf("at most %d scopes may be requested", maxRequestedScopes)
	}
	if req.TTLSeconds < 0 || req.TTLSeconds > int(mint.MaxTTL.Seconds()) {
		return nil, fmt.Errorf("ttl_seconds must be between 0 and %d", int(mint.MaxTTL.Seconds()))
	}
	return &req, nil
}

func (s *Server) tooMany(w http.ResponseWriter, retry time.Duration) {
	secs := max(1, int(retry.Seconds()+0.999))
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeJSON(w, http.StatusTooManyRequests, ErrorResponse{Error: "rate_limited"})
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/jwk-set+json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(s.d.Signer.JWKS())
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
