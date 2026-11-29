package captcha

import (
	"context"
	"strings"

	authkit "github.com/andywang2011/go-auth-kit"
)

// Gate validates captcha challenges via an injected verifier.
type Gate struct {
	verifier authkit.CaptchaVerifier
}

// New constructs a Gate.
func New(verifier authkit.CaptchaVerifier) *Gate {
	return &Gate{verifier: verifier}
}

// Require enforces a solved captcha.
//
//   - empty key/answer           -> CodeCaptchaRequired
//   - verifier missing / error   -> CodeCaptchaRequired (fail closed)
//   - mismatch / expired         -> CodeCaptchaInvalid
//   - success                    -> nil
func (g *Gate) Require(ctx context.Context, captchaKey, answer string) error {
	if g == nil || g.verifier == nil {
		return authkit.NewError(authkit.CodeCaptchaRequired, "captcha verifier missing")
	}
	if strings.TrimSpace(captchaKey) == "" || strings.TrimSpace(answer) == "" {
		return authkit.NewError(authkit.CodeCaptchaRequired, "captcha required")
	}
	ok, err := g.verifier.Verify(ctx, captchaKey, answer)
	if err != nil {
		return authkit.WrapError(authkit.CodeCaptchaRequired, "captcha check failed", err)
	}
	if !ok {
		return authkit.NewError(authkit.CodeCaptchaInvalid, "captcha invalid")
	}
	return nil
}
