package lockout_test

import (
	"context"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/lockout"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

func TestIsLockedFailClosedTreatsRedisErrorAsLocked(t *testing.T) {
	kv := &errKV{KV: memstore.NewKV(), failGet: true}
	p := authkit.MemberPolicy()
	p.Lockout.RedisDegrade = authkit.RedisDegradeFailClosed
	svc := lockout.New(kv, p.Lockout, p.Captcha)
	locked, err := svc.IsLocked(context.Background(), "login", "x")
	if err == nil || !locked {
		t.Fatalf("fail_closed: want locked=true with err, got locked=%v err=%v", locked, err)
	}
}

func TestIsLockedCaptchaOnlyReturnsErrorUnlocked(t *testing.T) {
	kv := &errKV{KV: memstore.NewKV(), failGet: true}
	p := authkit.MemberPolicy()
	p.Lockout.RedisDegrade = authkit.RedisDegradeCaptchaOnly
	svc := lockout.New(kv, p.Lockout, p.Captcha)
	locked, err := svc.IsLocked(context.Background(), "login", "x")
	if err == nil || locked {
		t.Fatalf("captcha_only: want locked=false with err, got locked=%v err=%v", locked, err)
	}
	need, cerr := svc.RequiresCaptcha(context.Background(), "login", "x")
	if !need || cerr == nil {
		t.Fatalf("captcha_only: want captcha+err, need=%v err=%v", need, cerr)
	}
}

func TestRecordFailureDoesNotWriteUnusedIPKey(t *testing.T) {
	kv := memstore.NewKV()
	p := authkit.MemberPolicy()
	p.Lockout.ByIP = true
	svc := lockout.New(kv, p.Lockout, p.Captcha)
	ctx := context.Background()
	if err := svc.RecordFailure(ctx, "login", "bob", "1.1.1.1"); err != nil {
		t.Fatal(err)
	}
	if v, _ := kv.Get(ctx, "authkit:member:fail:login:bob:1.1.1.1"); len(v) != 0 {
		t.Fatalf("account+IP counter written but never read: %q", v)
	}
	if n, _ := svc.FailCount(ctx, "login", "bob"); n != 1 {
		t.Fatalf("account counter=%d want 1", n)
	}
}
