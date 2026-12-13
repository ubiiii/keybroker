// Package replay remembers inbound token identifiers until they expire so the
// same OIDC token cannot be exchanged twice.
//
// The cache is in memory and therefore per process. Running more than one
// replica needs a shared store (see README "Limitations").
package replay

import (
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

var (
	// ErrReplay means the token was already presented.
	ErrReplay = errors.New("replay: token already used")
	// ErrFull means the cache is at capacity with unexpired entries. The
	// caller should fail closed.
	ErrFull = errors.New("replay: cache full")
)

// Cache is a bounded set of (key, expiry) pairs. Safe for concurrent use.
type Cache struct {
	mu      sync.Mutex
	entries map[[32]byte]time.Time
	max     int
	now     func() time.Time
}

// New returns a cache that holds at most max unexpired entries.
func New(max int, now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{entries: make(map[[32]byte]time.Time), max: max, now: now}
}

// Key builds the cache key from issuer and jti. Hashing keeps memory per entry
// fixed regardless of how long an attacker makes the jti.
func Key(issuer, jti string) [32]byte {
	h := sha256.New()
	h.Write([]byte(issuer))
	h.Write([]byte{0})
	h.Write([]byte(jti))
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// CheckAndStore records key until expiresAt. It returns ErrReplay if the key
// is already present and unexpired, or ErrFull if there is no room.
func (c *Cache) CheckAndStore(key [32]byte, expiresAt time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if exp, ok := c.entries[key]; ok && now.Before(exp) {
		return ErrReplay
	}
	if len(c.entries) >= c.max {
		c.sweepLocked(now)
		if len(c.entries) >= c.max {
			return ErrFull
		}
	}
	c.entries[key] = expiresAt
	return nil
}

// Len returns the number of stored entries (including not-yet-swept expired
// ones).
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// Sweep removes expired entries. Call periodically to bound memory between
// bursts.
func (c *Cache) Sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked(c.now())
}

func (c *Cache) sweepLocked(now time.Time) {
	for k, exp := range c.entries {
		if !now.Before(exp) {
			delete(c.entries, k)
		}
	}
}
