package authkit

import "fmt"

// Kit is the facade returned by New. Callers compose capability packages
// (password, lockout, captcha, session, …) using Deps and Policy.
type Kit struct {
	Deps   Deps
	Policy Policy
}

// New validates Deps/Policy and returns a Kit facade.
func New(deps Deps, policy Policy) (*Kit, error) {
	deps = deps.withDefaults()
	if deps.KV == nil {
		return nil, NewError(CodeInvalidParam, "Deps.KV is required")
	}
	if policy.Subject == "" {
		return nil, NewError(CodeInvalidParam, "Policy.Subject is required")
	}
	if policy.Password.MinLen <= 0 {
		policy.Password.MinLen = 8
	}
	if policy.Password.MaxLen <= 0 {
		policy.Password.MaxLen = 64
	}
	if policy.Session.AccessTokenBytes <= 0 {
		policy.Session.AccessTokenBytes = 50
	}
	if policy.Session.RefreshTokenBytes <= 0 {
		policy.Session.RefreshTokenBytes = 64
	}
	if policy.Captcha.Mode == "" {
		policy.Captcha.Mode = CaptchaThreshold
	}
	if policy.Lockout.MaxFails <= 0 {
		policy.Lockout.MaxFails = 5
	}
	return &Kit{Deps: deps, Policy: policy}, nil
}

// MustNew is like New but panics on error (examples only).
func MustNew(deps Deps, policy Policy) *Kit {
	k, err := New(deps, policy)
	if err != nil {
		panic(fmt.Sprintf("authkit.New: %v", err))
	}
	return k
}
