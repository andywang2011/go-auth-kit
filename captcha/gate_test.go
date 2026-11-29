package captcha_test

import (
	"context"
	"errors"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/captcha"
)

type fakeVerifier struct {
	ok  bool
	err error
}

func (f fakeVerifier) Verify(context.Context, string, string) (bool, error) {
	return f.ok, f.err
}

func TestGateSemantics(t *testing.T) {
	g := captcha.New(fakeVerifier{ok: true})
	if err := g.Require(context.Background(), "k", "a"); err != nil {
		t.Fatal(err)
	}
	if err := g.Require(context.Background(), "", "a"); authkit.CodeOf(err) != authkit.CodeCaptchaRequired {
		t.Fatalf("empty: %v", err)
	}
	g2 := captcha.New(fakeVerifier{ok: false})
	if err := g2.Require(context.Background(), "k", "a"); authkit.CodeOf(err) != authkit.CodeCaptchaInvalid {
		t.Fatalf("invalid: %v", err)
	}
	g3 := captcha.New(fakeVerifier{err: errors.New("down")})
	if err := g3.Require(context.Background(), "k", "a"); authkit.CodeOf(err) != authkit.CodeCaptchaRequired {
		t.Fatalf("checker err: %v", err)
	}
	g4 := captcha.New(nil)
	if err := g4.Require(context.Background(), "k", "a"); authkit.CodeOf(err) != authkit.CodeCaptchaRequired {
		t.Fatalf("nil verifier: %v", err)
	}
}
