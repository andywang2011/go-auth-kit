package lockout_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/lockout"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

type errKV struct {
	*memstore.KV
	failGet bool
}

func (e *errKV) Get(ctx context.Context, key string) ([]byte, error) {
	if e.failGet {
		return nil, errors.New("redis down")
	}
	return e.KV.Get(ctx, key)
}

func TestAdminAlwaysCaptcha(t *testing.T) {
	kv := memstore.NewKV()
	p := authkit.AdminPolicy()
	svc := lockout.New(kv, p.Lockout, p.Captcha)
	need, err := svc.RequiresCaptcha(context.Background(), "login", "alice")
	if err != nil || !need {
		t.Fatalf("admin always captcha: need=%v err=%v", need, err)
	}
}

func TestMemberThresholdAndLock(t *testing.T) {
	kv := memstore.NewKV()
	p := authkit.MemberPolicy()
	svc := lockout.New(kv, p.Lockout, p.Captcha)
	ctx := context.Background()

	need, err := svc.RequiresCaptcha(ctx, "login", "bob")
	if err != nil || need {
		t.Fatalf("fresh should not need captcha: %v %v", need, err)
	}
	for i := 0; i < 3; i++ {
		if err := svc.RecordFailure(ctx, "login", "bob", "1.1.1.1"); err != nil {
			t.Fatal(err)
		}
	}
	need, err = svc.RequiresCaptcha(ctx, "login", "bob")
	if err != nil || !need {
		t.Fatalf("after 3 fails need captcha: %v %v", need, err)
	}
	for i := 0; i < 2; i++ {
		if err := svc.RecordFailure(ctx, "login", "bob", "1.1.1.1"); err != nil {
			t.Fatal(err)
		}
	}
	locked, err := svc.IsLocked(ctx, "login", "bob")
	if err != nil || !locked {
		t.Fatalf("should lock after 5: locked=%v err=%v", locked, err)
	}
	if !kv.HasTTL("authkit:member:fail:login:bob") {
		t.Fatal("fail key must have TTL")
	}
	if err := svc.Clear(ctx, "login", "bob", "1.1.1.1"); err != nil {
		t.Fatal(err)
	}
	locked, _ = svc.IsLocked(ctx, "login", "bob")
	if locked {
		t.Fatal("cleared")
	}
}

func TestRedisErrorForcesCaptcha(t *testing.T) {
	base := memstore.NewKV()
	kv := &errKV{KV: base, failGet: true}
	p := authkit.MemberPolicy()
	svc := lockout.New(kv, p.Lockout, p.Captcha)
	need, err := svc.RequiresCaptcha(context.Background(), "login", "x")
	if !need || err == nil {
		t.Fatalf("want captcha+err, need=%v err=%v", need, err)
	}
}

func TestConcurrentIncrNoLostCounts(t *testing.T) {
	kv := memstore.NewKV()
	p := authkit.MemberPolicy()
	svc := lockout.New(kv, p.Lockout, p.Captcha)
	ctx := context.Background()
	var wg sync.WaitGroup
	const n = 50
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			_ = svc.RecordFailure(ctx, "login", "conc", "")
		}()
	}
	wg.Wait()
	got, err := svc.FailCount(ctx, "login", "conc")
	if err != nil || got != n {
		t.Fatalf("want %d got %d err=%v", n, got, err)
	}
	if !kv.HasTTL("authkit:member:fail:login:conc") {
		t.Fatal("counter must keep TTL after concurrent incr")
	}
}
