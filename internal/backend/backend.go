// Package backend defines an optional second step after a token is minted:
// exchanging the grant for a cloud-provider credential.
//
// Only a mock implementation exists. A GCP implementation would call the
// Security Token Service (sts.googleapis.com/v1/token) with keybroker's own
// identity and then iamcredentials generateAccessToken for a target service
// account; see README "GCP backend (design only)". It is intentionally not
// implemented so that nothing in this repository can call a cloud API.
package backend

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/utkarshlubal/keybroker/internal/mint"
)

// Grant is what the policy engine allowed.
type Grant struct {
	Subject  string
	Rule     string
	Scopes   []string
	Audience string
	TTL      time.Duration
}

// Credential is a downstream credential. Token is a secret: it is returned to
// the caller and never logged.
type Credential struct {
	Type      string    `json:"type"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Exchanger turns a grant into a cloud credential.
type Exchanger interface {
	Name() string
	Exchange(ctx context.Context, g Grant) (*Credential, error)
}

// Registry maps backend names (as used in policy rules) to implementations.
type Registry map[string]Exchanger

// Get returns the named backend.
func (r Registry) Get(name string) (Exchanger, error) {
	if e, ok := r[name]; ok {
		return e, nil
	}
	return nil, fmt.Errorf("backend %q is not configured", name)
}

// Mock returns an obviously fake opaque credential. It performs no I/O.
type Mock struct {
	Now func() time.Time
}

// Name implements Exchanger.
func (Mock) Name() string { return "mock" }

// Exchange implements Exchanger.
func (m Mock) Exchange(ctx context.Context, g Grant) (*Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if g.TTL <= 0 {
		return nil, errors.New("mock: ttl must be positive")
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	id, err := mint.RandomID()
	if err != nil {
		return nil, err
	}
	return &Credential{
		Type:      "mock_access_token",
		Token:     "mock." + id,
		ExpiresAt: now().Add(g.TTL).UTC().Truncate(time.Second),
	}, nil
}
