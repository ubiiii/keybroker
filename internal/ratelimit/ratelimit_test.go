package ratelimit_test

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/utkarshlubal/keybroker/internal/ratelimit"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func TestBucket(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	l := ratelimit.New(60, 3, 100, clk.now) // 1 token/s, burst 3

	steps := []struct {
		advance time.Duration
		key     string
		want    bool
	}{
		{0, "a", true}, {0, "a", true}, {0, "a", true}, // burst
		{0, "a", false}, // exhausted
		{0, "b", true},  // independent key
		{500 * time.Millisecond, "a", false},
		{500 * time.Millisecond, "a", true}, // 1s later: one token
		{0, "a", false},
		{10 * time.Second, "a", true}, // refills, capped at burst
		{0, "a", true}, {0, "a", true},
		{0, "a", false},
	}
	for i, s := range steps {
		clk.add(s.advance)
		ok, retry := l.Allow(s.key)
		if ok != s.want {
			t.Fatalf("step %d: allow=%v want %v", i, ok, s.want)
		}
		if !ok && retry <= 0 {
			t.Fatalf("step %d: no retry-after on deny", i)
		}
	}
}

func TestMaxKeysEvictsIdleThenFailsClosed(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	l := ratelimit.New(60, 2, 2, clk.now)
	l.Allow("a")
	l.Allow("b")
	if ok, _ := l.Allow("c"); ok {
		t.Fatal("new key admitted while table full of active buckets")
	}
	clk.add(time.Minute) // a and b fully refill -> evictable
	if ok, _ := l.Allow("c"); !ok {
		t.Fatal("idle buckets were not evicted")
	}
	if l.Len() != 1 {
		t.Fatalf("len=%d", l.Len())
	}
}

func TestZeroRateDeniesAfterBurst(t *testing.T) {
	l := ratelimit.New(0, 1, 10, nil)
	if ok, _ := l.Allow("k"); !ok {
		t.Fatal("first request denied")
	}
	if ok, retry := l.Allow("k"); ok || retry <= 0 {
		t.Fatal("zero-rate limiter refilled")
	}
}

func TestConcurrentNeverExceedsBurst(t *testing.T) {
	l := ratelimit.New(0.0001, 10, 100, nil)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if ok, _ := l.Allow(fmt.Sprint("k", i%2)); ok {
				allowed.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := allowed.Load(); got != 20 {
		t.Fatalf("allowed %d, want exactly 20 (burst 10 x 2 keys)", got)
	}
}
