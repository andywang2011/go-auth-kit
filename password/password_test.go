package password_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/password"
	"github.com/andywang2011/go-crypto/pwhash"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func TestHashAndVerifyArgon2(t *testing.T) {
	svc := password.New(authkit.MemberPolicy().Password, nil)
	ctx := context.Background()
	h, err := svc.Hash(ctx, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	vr, err := svc.Verify(ctx, "correct horse", h, "")
	if err != nil || !vr.OK || vr.NeedsUpgrade {
		t.Fatalf("verify: %+v err=%v", vr, err)
	}
	vr, err = svc.Verify(ctx, "wrong", h, "")
	if err != nil || vr.OK {
		t.Fatalf("want fail: %+v err=%v", vr, err)
	}
}

func TestLegacySHA256NeedsUpgrade(t *testing.T) {
	svc := password.New(authkit.AdminPolicy().Password, nil)
	ctx := context.Background()
	salt := "salt1"
	sum := sha256.Sum256([]byte("secret" + salt))
	legacy := hex.EncodeToString(sum[:])
	vr, err := svc.Verify(ctx, "secret", legacy, salt)
	if err != nil || !vr.OK || !vr.NeedsUpgrade {
		t.Fatalf("legacy: %+v err=%v", vr, err)
	}
	h, upgraded, err := svc.MaybeUpgrade(ctx, "secret", vr)
	if err != nil || !upgraded || h == "" {
		t.Fatalf("upgrade: h=%q up=%v err=%v", h, upgraded, err)
	}
	ok, _, err := pwhash.VerifyContext(ctx, "secret", h, "")
	if err != nil || !ok {
		t.Fatal("upgraded hash should verify")
	}
}

func TestRejectEmptyHash(t *testing.T) {
	svc := password.New(authkit.AdminPolicy().Password, nil)
	_, err := svc.Verify(context.Background(), "x", "", "")
	if authkit.CodeOf(err) != authkit.CodeEmptyPasswordHash {
		t.Fatalf("got %v", err)
	}
}

func TestPasswordExpire(t *testing.T) {
	now := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	svc := password.New(authkit.AdminPolicy().Password, fixedClock{now})
	past := now.Add(-time.Hour)
	if err := svc.CheckExpired(&past); authkit.CodeOf(err) != authkit.CodePasswordExpired {
		t.Fatalf("want expired, got %v", err)
	}
	member := password.New(authkit.MemberPolicy().Password, fixedClock{now})
	if err := member.CheckExpired(&past); err != nil {
		t.Fatalf("member should not enforce expire: %v", err)
	}
}

func TestValidateLength(t *testing.T) {
	svc := password.New(authkit.MemberPolicy().Password, nil)
	if svc.ValidateLength("short") {
		t.Fatal("too short")
	}
	if !svc.ValidateLength("longenough") {
		t.Fatal("ok")
	}
}
