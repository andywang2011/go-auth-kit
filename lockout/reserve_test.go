package lockout_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/lockout"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

func reserveService() *lockout.Service {
	return lockout.New(memstore.NewKV(), authkit.LockoutPolicy{MaxFails: 3, LockDuration: time.Minute}, authkit.CaptchaPolicy{})
}

// L2: a concurrent burst gets exactly MaxFails attempts.
func TestS033_ReserveAttemptIsAtomic(t *testing.T) {
	s := reserveService()
	var granted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := s.ReserveAttempt(context.Background(), "admin", "alice")
			if err == nil && a != nil {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	if granted.Load() != 3 {
		t.Fatalf("granted=%d want 3", granted.Load())
	}
}

// A released attempt (no credential was compared) and Clear give the budget back.
func TestS033_ReserveAttemptReleaseAndClear(t *testing.T) {
	ctx := context.Background()
	s := reserveService()
	var last *lockout.Attempt
	for i := 0; i < 3; i++ {
		a, err := s.ReserveAttempt(ctx, "admin", "bob")
		if err != nil || a == nil {
			t.Fatalf("attempt %d: %v %v", i, a, err)
		}
		last = a
	}
	if a, err := s.ReserveAttempt(ctx, "admin", "bob"); err != nil || a != nil {
		t.Fatalf("budget should be spent: %v %v", a, err)
	}
	if err := last.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.ReserveAttempt(ctx, "admin", "bob"); a == nil {
		t.Fatal("released attempt should be available")
	}
	if err := s.Clear(ctx, "admin", "bob", ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if a, _ := s.ReserveAttempt(ctx, "admin", "bob"); a == nil {
			t.Fatalf("attempt %d after Clear refused", i)
		}
	}
}

// A nil KV disables lockout; Release on the result is safe.
func TestS033_ReserveAttemptWithoutKV(t *testing.T) {
	s := lockout.New(nil, authkit.LockoutPolicy{}, authkit.CaptchaPolicy{})
	a, err := s.ReserveAttempt(context.Background(), "admin", "x")
	if err != nil || a == nil || a.Release(context.Background()) != nil {
		t.Fatalf("%v %v", a, err)
	}
}
