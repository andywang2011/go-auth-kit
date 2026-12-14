package authkit_test

import (
	"errors"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
)

func TestAdminAndMemberPresets(t *testing.T) {
	a := authkit.AdminPolicy()
	m := authkit.MemberPolicy()
	if a.Captcha.Mode != authkit.CaptchaAlways || m.Captcha.Mode != authkit.CaptchaThreshold {
		t.Fatalf("captcha modes: admin=%s member=%s", a.Captcha.Mode, m.Captcha.Mode)
	}
	if a.Captcha.AfterFails != 1 || m.Captcha.AfterFails != 3 {
		t.Fatalf("after fails: admin=%d member=%d", a.Captcha.AfterFails, m.Captcha.AfterFails)
	}
	if !a.Session.RevokeRefreshOnLogout || !m.Session.RevokeRefreshOnLogout {
		t.Fatal("logout should revoke refresh by default")
	}
	if a.MFA.TicketConsume != authkit.TicketVerifyFirst {
		t.Fatal("ticket consume should be verify_first")
	}
}

func TestErrorIs(t *testing.T) {
	err := authkit.NewError(authkit.CodeBadPassword, "nope")
	if !errors.Is(err, authkit.NewError(authkit.CodeBadPassword, "")) {
		t.Fatal("errors.Is by code")
	}
	if authkit.CodeOf(err) != authkit.CodeBadPassword {
		t.Fatal(authkit.CodeOf(err))
	}
}

// T1-1-followup S-014: admins default to fail_closed when the KV store fails; members stay on captcha_only.
func TestKVDegradeDefaults(t *testing.T) {
	if got := authkit.AdminPolicy().Lockout.OnKVError; got != authkit.KVDegradeFailClosed {
		t.Fatalf("admin OnKVError=%q, want fail_closed", got)
	}
	if got := authkit.MemberPolicy().Lockout.OnKVError; got != authkit.KVDegradeCaptchaOnly {
		t.Fatalf("member OnKVError=%q, want captcha_only", got)
	}
}
