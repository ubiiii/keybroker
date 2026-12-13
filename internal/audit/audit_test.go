package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/utkarshlubal/keybroker/internal/audit"
)

const fakeJWT = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"

func TestEventIsJSONAndHashesJTI(t *testing.T) {
	var buf bytes.Buffer
	a := audit.New(audit.NewLogger(&buf))
	a.Log(context.Background(), audit.Event{
		RequestID: "r1", Decision: "allow", Reason: "rule_matched", Issuer: "https://gh",
		Subject: "repo:acme/x", InboundJTI: "secret-ish-jti", Rule: "r", Scopes: []string{"a"},
		Audience: "aud", TTL: 5 * time.Minute, IssuedJTI: "out", Latency: 3 * time.Millisecond,
	})
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("not JSON: %v: %s", err, buf.String())
	}
	if m["event"] != "token_exchange" || m["decision"] != "allow" || m["ttl_s"] != float64(300) {
		t.Fatalf("fields: %v", m)
	}
	if strings.Contains(buf.String(), "secret-ish-jti") {
		t.Fatal("raw inbound jti logged")
	}
	if m["inbound_jti_sha256"] != audit.HashID("secret-ish-jti") {
		t.Fatal("jti hash missing")
	}
}

func TestRedaction(t *testing.T) {
	var buf bytes.Buffer
	l := audit.NewLogger(&buf)
	l.Info("oops",
		"subject_token", "anything",
		"Authorization", "Bearer abc",
		"private_key", "pem",
		"detail", "failed to parse "+fakeJWT+" because",
		"harmless", "value",
	)
	out := buf.String()
	for _, leak := range []string{"anything", "Bearer abc", "pem\"", "eyJ", "c2lnbmF0dXJl"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, `"harmless":"value"`) || !strings.Contains(out, "failed to parse [REDACTED] because") {
		t.Errorf("over-redacted: %s", out)
	}
}

func TestDenyIsWarn(t *testing.T) {
	var buf bytes.Buffer
	audit.New(audit.NewLogger(&buf)).Log(context.Background(), audit.Event{Decision: "deny", Reason: "expired"})
	if !strings.Contains(buf.String(), `"level":"WARN"`) {
		t.Fatal(buf.String())
	}
}
