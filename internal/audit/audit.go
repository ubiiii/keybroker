// Package audit writes one structured JSON record per token-exchange
// decision.
//
// Records never contain bearer material. Two layers enforce that:
//  1. Event has no field that could hold a token; identifiers that are not
//     secret but are attacker-controlled (inbound jti) are hashed.
//  2. A slog ReplaceAttr hook redacts any attribute whose key looks like it
//     carries a credential, and any string value that looks like a JWT, in
//     case a future change logs one by mistake.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"time"
)

// Redacted replaces sensitive values.
const Redacted = "[REDACTED]"

var sensitiveKeys = []string{"token", "authorization", "assertion", "secret", "password", "private", "credential"}

// jwtLike matches compact JWS (3 segments) and JWE (5 segments)
// serializations: a base64url JSON header ("eyJ...") plus every following
// dot-separated segment, so no signature fragment is left behind.
var jwtLike = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*){1,4}`)

// NewLogger returns a JSON slog.Logger with redaction applied.
func NewLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{ReplaceAttr: redactAttr}))
}

func redactAttr(_ []string, a slog.Attr) slog.Attr {
	k := strings.ToLower(a.Key)
	for _, s := range sensitiveKeys {
		if strings.Contains(k, s) {
			return slog.String(a.Key, Redacted)
		}
	}
	if a.Value.Kind() == slog.KindString && jwtLike.MatchString(a.Value.String()) {
		return slog.String(a.Key, jwtLike.ReplaceAllString(a.Value.String(), Redacted))
	}
	return a
}

// Event is one decision.
type Event struct {
	RequestID   string
	RemoteAddr  string
	Decision    string // "allow" or "deny"
	Reason      string // short code
	Detail      string // human-readable detail (never contains tokens)
	Issuer      string
	Subject     string
	InboundJTI  string // hashed before logging
	Rule        string
	Scopes      []string
	Audience    string
	TTL         time.Duration
	IssuedJTI   string
	Backend     string
	Explanation []string
	Latency     time.Duration
}

// Logger writes audit events.
type Logger struct{ l *slog.Logger }

// New wraps a slog.Logger. Use NewLogger for the redacting handler.
func New(l *slog.Logger) *Logger { return &Logger{l: l} }

// Log writes e.
func (a *Logger) Log(ctx context.Context, e Event) {
	attrs := []slog.Attr{
		slog.String("event", "token_exchange"),
		slog.String("request_id", e.RequestID),
		slog.String("remote_addr", e.RemoteAddr),
		slog.String("decision", e.Decision),
		slog.String("reason", e.Reason),
		slog.Int64("latency_ms", e.Latency.Milliseconds()),
	}
	add := func(k, v string) {
		if v != "" {
			attrs = append(attrs, slog.String(k, v))
		}
	}
	add("detail", e.Detail)
	add("issuer", e.Issuer)
	add("subject", e.Subject)
	if e.InboundJTI != "" {
		attrs = append(attrs, slog.String("inbound_jti_sha256", HashID(e.InboundJTI)))
	}
	add("rule", e.Rule)
	if len(e.Scopes) > 0 {
		attrs = append(attrs, slog.Any("scopes", e.Scopes))
	}
	add("audience", e.Audience)
	if e.TTL > 0 {
		attrs = append(attrs, slog.Int64("ttl_s", int64(e.TTL.Seconds())))
	}
	add("issued_jti", e.IssuedJTI)
	add("backend", e.Backend)
	if len(e.Explanation) > 0 {
		attrs = append(attrs, slog.Any("explanation", e.Explanation))
	}
	level := slog.LevelInfo
	if e.Decision != "allow" {
		level = slog.LevelWarn
	}
	a.l.LogAttrs(ctx, level, "decision", attrs...)
}

// HashID returns a short, stable SHA-256 prefix of s for correlation without
// storing the raw value.
func HashID(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:12])
}
