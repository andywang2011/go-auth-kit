package mfa_test

import (
	"context"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/store/memstore"
	"github.com/pquerna/otp/totp"
)

// S-008: with TOTP switched off no new binding completes, not even one set up
// before the switch; members already bound keep verifying.
func TestDisabledTOTPBlocksNewBindingOnly(t *testing.T) {
	ctx := context.Background()
	kv := memstore.NewKV()
	db := memstore.NewStore()
	cipher := testCipher(t)
	build := func(enabled bool) *mfa.Service {
		p := authkit.MemberPolicy().MFA
		p.TOTPEnabled = enabled
		return mfa.New(p, mfa.NewMemTotp(db), mfa.NewMemRecovery(db), &mfa.KVTicketStore{KV: kv}, cipher, mfa.StaticPolicy{}, kv, "authkit:member:")
	}
	on, off := build(true), build(false)

	_, boundSecret, err := on.Setup(ctx, "member", 1, "a")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(boundSecret, time.Now())
	recovery, err := on.Enable(ctx, "member", 1, code)
	if err != nil || len(recovery) == 0 {
		t.Fatalf("enable: %v", err)
	}
	if err := off.Verify(ctx, "member", 1, recovery[0]); err != nil {
		t.Fatalf("bound member must still verify: %v", err)
	}

	_, pending, err := on.Setup(ctx, "member", 2, "b")
	if err != nil {
		t.Fatal(err)
	}
	code, _ = totp.GenerateCode(pending, time.Now())
	if _, err := off.Enable(ctx, "member", 2, code); authkit.CodeOf(err) != authkit.CodeForbidden {
		t.Fatalf("pending binding must be refused, got %v", err)
	}
}
