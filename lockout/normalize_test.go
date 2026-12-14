package lockout_test

import (
	"context"
	"strings"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/lockout"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

// Rotating the case of an identifier must not give a fresh failure budget.
func TestIdentifierCaseDoesNotResetBudget(t *testing.T) {
	p := authkit.MemberPolicy()
	p.Lockout.MaxFails = 2
	svc := lockout.New(memstore.NewKV(), p.Lockout, p.Captcha)
	ctx := context.Background()
	_ = svc.RecordFailure(ctx, "login", "Alice", "")
	_ = svc.RecordFailure(ctx, "login", " alice ", "")
	if locked, _ := svc.IsLocked(ctx, "login", "ALICE"); !locked {
		t.Fatal("case/space variants must share one counter")
	}
	long := strings.Repeat("x", 10000)
	_ = svc.RecordFailure(ctx, "login", long, "")
	if n, _ := svc.FailCount(ctx, "login", long); n != 1 {
		t.Fatalf("long identifier count=%d", n)
	}
}
