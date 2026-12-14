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

func enrolled(t *testing.T, withRecovery bool) (*mfa.Service, *memstore.MFAStore, string) {
	t.Helper()
	kv := memstore.NewKV()
	db := memstore.NewStore().MFA()
	var codes mfa.RecoveryStore
	if withRecovery {
		codes = db
	}
	svc := mfa.New(authkit.MemberPolicy().MFA, db, codes, nil, testCipher(t), nil, kv, "")
	ctx := context.Background()
	_, secret, err := svc.Setup(ctx, "member", 5, "u")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	if _, err := svc.Enable(ctx, "member", 5, code); err != nil {
		t.Fatal(err)
	}
	return svc, db, secret
}

// With recovery codes switched off, Enable must not hand out codes that were
// never stored (they would look valid to the user and never work).
func TestNilRecoveryStoreIssuesNoCodes(t *testing.T) {
	kv := memstore.NewKV()
	db := memstore.NewStore().MFA()
	svc := mfa.New(authkit.MemberPolicy().MFA, db, nil, nil, testCipher(t), nil, kv, "")
	ctx := context.Background()
	_, secret, _ := svc.Setup(ctx, "member", 1, "u")
	code, _ := totp.GenerateCode(secret, time.Now())
	got, err := svc.Enable(ctx, "member", 1, code)
	if err != nil || got != nil {
		t.Fatalf("codes=%v err=%v", got, err)
	}
	if _, err := svc.RegenerateRecovery(ctx, "member", 1); authkit.CodeOf(err) != authkit.CodeForbidden {
		t.Fatalf("regenerate without store: %v", err)
	}
}

func TestRegenerateRecoveryReplacesOldCodes(t *testing.T) {
	svc, _, _ := enrolled(t, true)
	ctx := context.Background()
	first, err := svc.RegenerateRecovery(ctx, "member", 5)
	if err != nil || len(first) == 0 {
		t.Fatalf("%v %v", first, err)
	}
	second, err := svc.RegenerateRecovery(ctx, "member", 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Verify(ctx, "member", 5, first[0]); authkit.CodeOf(err) != authkit.CodeMFAInvalid {
		t.Fatalf("old code still valid: %v", err)
	}
	if err := svc.Verify(ctx, "member", 5, second[0]); err != nil {
		t.Fatalf("new code: %v", err)
	}
}

func TestDisableWipesSecretAndCodes(t *testing.T) {
	svc, db, secret := enrolled(t, true)
	ctx := context.Background()
	codes, _ := svc.RegenerateRecovery(ctx, "member", 5)
	if err := svc.Disable(ctx, "member", 5); err != nil {
		t.Fatal(err)
	}
	row, _ := db.GetBySubject(ctx, "member", 5)
	if row == nil || row.Enabled || row.SecretEnc != "" {
		t.Fatalf("row after disable: %+v", row)
	}
	next, _ := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	if err := svc.Verify(ctx, "member", 5, next); authkit.CodeOf(err) != authkit.CodeMFAInvalid {
		t.Fatalf("totp after disable: %v", err)
	}
	if err := svc.Verify(ctx, "member", 5, codes[0]); authkit.CodeOf(err) != authkit.CodeMFAInvalid {
		t.Fatalf("recovery after disable: %v", err)
	}
	if _, err := svc.RegenerateRecovery(ctx, "member", 5); authkit.CodeOf(err) != authkit.CodeMFASetupRequired {
		t.Fatalf("regenerate after disable: %v", err)
	}
}
