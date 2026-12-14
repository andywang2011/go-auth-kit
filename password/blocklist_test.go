package password_test

import (
	"context"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/password"
)

func TestNewBlocklist_NormalizesAndIgnoresBlank(t *testing.T) {
	b := password.NewBlocklist("  Hunter22Hunter ", "", "   ")
	if !b.Contains("hunter22hunter") || !b.Contains("HUNTER22HUNTER") || !b.Contains(" Hunter22Hunter ") {
		t.Fatal("blocklist must match case-insensitively and trimmed")
	}
	if b.Contains("") || b.Contains("something-else") {
		t.Fatal("blank/unknown must not match")
	}
}

func TestCommonPasswords_BuiltIn(t *testing.T) {
	b := password.CommonPasswords()
	for _, pw := range []string{"password", "Password123", "12345678", "qwerty123", "iloveyou", "Admin@123", "letmein1"} {
		if !b.Contains(pw) {
			t.Errorf("%q should be on the built-in list", pw)
		}
	}
	if b.Contains("tr0ub4dor&3-horse-staple") {
		t.Fatal("strong passphrase must not match")
	}
}

func TestValidateNew_DefaultAllowsCommonWhenCheckBreachedOff(t *testing.T) {
	pol := authkit.MemberPolicy().Password
	pol.CheckBreached = false
	svc := password.New(pol, nil)
	if err := svc.ValidateNew("password123"); err != nil {
		t.Fatalf("CheckBreached off must keep legacy behaviour: %v", err)
	}
}

func TestValidateNew_CheckBreachedUsesBuiltIn(t *testing.T) {
	pol := authkit.AdminPolicy().Password
	pol.CheckBreached = true
	svc := password.New(pol, nil)
	if err := svc.ValidateNew("Password123"); authkit.CodeOf(err) != authkit.CodePasswordWeak {
		t.Fatalf("common password must be weak, got %v", err)
	}
	if err := svc.ValidateNew("tr0ub4dor&3-horse"); err != nil {
		t.Fatalf("strong password rejected: %v", err)
	}
	// The length check still takes precedence.
	if err := svc.ValidateNew("short"); authkit.CodeOf(err) != authkit.CodePasswordWeak {
		t.Fatalf("short: %v", err)
	}
}

func TestValidateNew_InjectedBlocklistAppliesWithoutPolicyFlag(t *testing.T) {
	svc := password.New(authkit.MemberPolicy().Password, nil).
		WithBlocklist(password.NewBlocklist("Corp-Winter-2026"))
	if err := svc.ValidateNew("corp-winter-2026"); authkit.CodeOf(err) != authkit.CodePasswordWeak {
		t.Fatalf("injected entry must be rejected, got %v", err)
	}
	// An injected list replaces the built-in list.
	if err := svc.ValidateNew("password123"); err != nil {
		t.Fatalf("injected list replaces built-in: %v", err)
	}
	// nil restores the default (policy switch off: no list lookup).
	svc.WithBlocklist(nil)
	if err := svc.ValidateNew("corp-winter-2026"); err != nil {
		t.Fatalf("nil must clear injected list: %v", err)
	}
}

func TestValidateChange(t *testing.T) {
	pol := authkit.AdminPolicy().Password
	pol.CheckBreached = true
	svc := password.New(pol, nil)
	ctx := context.Background()
	cur, err := svc.Hash(ctx, "tr0ub4dor&3-horse")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ValidateChange(ctx, "tr0ub4dor&3-horse", cur); authkit.CodeOf(err) != authkit.CodePasswordWeak {
		t.Fatalf("same password must be rejected, got %v", err)
	}
	if err := svc.ValidateChange(ctx, "another-Str0ng-pass", cur); err != nil {
		t.Fatalf("different password must pass: %v", err)
	}
	// Without a current hash (first-time set) only the strength check runs.
	if err := svc.ValidateChange(ctx, "another-Str0ng-pass", ""); err != nil {
		t.Fatalf("empty current hash: %v", err)
	}
	// A failed strength check is returned first.
	if err := svc.ValidateChange(ctx, "password123", cur); authkit.CodeOf(err) != authkit.CodePasswordWeak {
		t.Fatalf("weak new password: %v", err)
	}
}

func TestValidateChange_VerifyErrorFailsClosed(t *testing.T) {
	svc := password.New(authkit.AdminPolicy().Password, nil)
	// A stored hash whose argon2id parameters exceed the limits cannot be verified: it must return an error, not be let through.
	bad := "$argon2id$v=19$m=4194304,t=100,p=64$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if err := svc.ValidateChange(context.Background(), "another-Str0ng-pass", bad); err == nil {
		t.Fatal("unverifiable current hash must fail closed")
	}
}
