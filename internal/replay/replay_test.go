package replay_test

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/utkarshlubal/keybroker/internal/replay"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func TestCheckAndStore(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	c := replay.New(10, clk.now)
	k := replay.Key("iss", "jti-1")
	exp := clk.now().Add(time.Minute)

	steps := []struct {
		name    string
		advance time.Duration
		key     [32]byte
		want    error
	}{
		{"first use", 0, k, nil},
		{"replay", 0, k, replay.ErrReplay},
		{"replay just before expiry", 59 * time.Second, k, replay.ErrReplay},
		{"same jti other issuer", 0, replay.Key("other", "jti-1"), nil},
		{"after expiry the entry is gone (token itself is expired anyway)", 2 * time.Second, k, nil},
	}
	for _, s := range steps {
		clk.add(s.advance)
		if err := c.CheckAndStore(s.key, exp); !errors.Is(err, s.want) {
			t.Fatalf("%s: got %v want %v", s.name, err, s.want)
		}
	}
}

func TestKeyIsUnambiguous(t *testing.T) {
	if replay.Key("ab", "c") == replay.Key("a", "bc") {
		t.Fatal("issuer/jti concatenation is ambiguous")
	}
}

func TestFullCacheFailsClosedThenRecovers(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	c := replay.New(3, clk.now)
	exp := clk.now().Add(time.Minute)
	for i := 0; i < 3; i++ {
		if err := c.CheckAndStore(replay.Key("i", fmt.Sprint(i)), exp); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.CheckAndStore(replay.Key("i", "x"), exp); !errors.Is(err, replay.ErrFull) {
		t.Fatalf("got %v, want ErrFull", err)
	}
	clk.add(2 * time.Minute) // everything expired; insert sweeps
	if err := c.CheckAndStore(replay.Key("i", "x"), clk.now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if c.Len() != 1 {
		t.Fatalf("len=%d after sweep", c.Len())
	}
}

func TestSweep(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	c := replay.New(10, clk.now)
	_ = c.CheckAndStore(replay.Key("i", "short"), clk.now().Add(time.Second))
	_ = c.CheckAndStore(replay.Key("i", "long"), clk.now().Add(time.Hour))
	clk.add(time.Minute)
	c.Sweep()
	if c.Len() != 1 {
		t.Fatalf("len=%d", c.Len())
	}
}

func TestConcurrentSameJTIOnlyOneWins(t *testing.T) {
	c := replay.New(1000, nil)
	k := replay.Key("i", "race")
	exp := time.Now().Add(time.Minute)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.CheckAndStore(k, exp) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d goroutines exchanged the same token", wins.Load())
	}
}
