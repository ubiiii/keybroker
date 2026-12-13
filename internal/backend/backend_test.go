package backend_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/utkarshlubal/keybroker/internal/backend"
)

func TestMock(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	reg := backend.Registry{"mock": backend.Mock{Now: func() time.Time { return now }}}
	be, err := reg.Get("mock")
	if err != nil {
		t.Fatal(err)
	}
	c, err := be.Exchange(context.Background(), backend.Grant{Subject: "s", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.Token, "mock.") || !c.ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("%+v", c)
	}
	if _, err := reg.Get("gcp"); err == nil {
		t.Fatal("unknown backend resolved")
	}
	if _, err := be.Exchange(context.Background(), backend.Grant{}); err == nil {
		t.Fatal("zero ttl accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := be.Exchange(ctx, backend.Grant{TTL: time.Minute}); err == nil {
		t.Fatal("cancelled context ignored")
	}
}
