package password

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-crypto/pwhash"
)

// Service validates and hashes passwords according to Policy.Password.
type Service struct {
	policy    authkit.PasswordPolicy
	clock     authkit.Clock
	blocklist Blocklist
}

// New constructs a password Service.
func New(policy authkit.PasswordPolicy, clock authkit.Clock) *Service {
	if clock == nil {
		clock = authkit.SystemClock{}
	}
	if policy.MinLen <= 0 {
		policy.MinLen = 8
	}
	if policy.MaxLen <= 0 {
		policy.MaxLen = 64
	}
	return &Service{policy: policy, clock: clock}
}

// ValidateLength checks MinLen/MaxLen rune bounds.
func (s *Service) ValidateLength(pw string) bool {
	n := utf8.RuneCountInString(pw)
	return n >= s.policy.MinLen && n <= s.policy.MaxLen
}

// WithBlocklist injects the weak-password list consulted by ValidateNew and
// ValidateChange. An injected list applies regardless of Policy.CheckBreached
// and replaces the built-in CommonPasswords; nil clears it. Call it while wiring
// the Service, before concurrent use. It returns s for chaining.
func (s *Service) WithBlocklist(b Blocklist) *Service {
	s.blocklist = b
	return s
}

func (s *Service) activeBlocklist() Blocklist {
	if s.blocklist != nil {
		return s.blocklist
	}
	if s.policy.CheckBreached {
		return CommonPasswords()
	}
	return nil
}

// ValidateNew rejects weak passwords before hashing: length bounds, then (when
// Policy.CheckBreached is set or a Blocklist is injected) known-weak passwords.
func (s *Service) ValidateNew(pw string) error {
	if !s.ValidateLength(pw) {
		return authkit.NewError(authkit.CodePasswordWeak, "password length out of range")
	}
	if b := s.activeBlocklist(); b != nil && b.Contains(pw) {
		return authkit.NewError(authkit.CodePasswordWeak, "password is on the common-password list")
	}
	return nil
}

// ValidateChange runs ValidateNew and additionally rejects a new password equal
// to the current one (checked against the stored hash, so the old plaintext is
// not needed). An empty currentEncoded skips the same-password check. When the
// stored hash cannot be verified the error is returned (fail closed).
func (s *Service) ValidateChange(ctx context.Context, newPw, currentEncoded string) error {
	if err := s.ValidateNew(newPw); err != nil {
		return err
	}
	if strings.TrimSpace(currentEncoded) == "" {
		return nil
	}
	vr, err := s.Verify(ctx, newPw, currentEncoded)
	if err != nil {
		return err
	}
	if vr.OK {
		return authkit.NewError(authkit.CodePasswordWeak, "new password must differ from the current password")
	}
	return nil
}

// Hash returns an argon2id PHC string.
func (s *Service) Hash(ctx context.Context, pw string) (string, error) {
	if err := s.ValidateNew(pw); err != nil {
		return "", err
	}
	h, err := pwhash.HashContext(ctx, pw)
	if err != nil {
		if errors.Is(err, pwhash.ErrBusy) {
			return "", authkit.WrapError(authkit.CodeBusy, "password hash busy", err)
		}
		return "", authkit.WrapError(authkit.CodeInternal, "hash failed", err)
	}
	return h, nil
}

// VerifyResult is the outcome of Verify.
type VerifyResult struct {
	OK           bool
	NeedsUpgrade bool
}

// Verify checks password against a stored argon2id or bcrypt hash. bcrypt
// matches set NeedsUpgrade.
func (s *Service) Verify(ctx context.Context, pw, encoded string) (VerifyResult, error) {
	if s.policy.RejectEmptyHash && strings.TrimSpace(encoded) == "" {
		return VerifyResult{}, authkit.NewError(authkit.CodeEmptyPasswordHash, "empty password hash")
	}
	if len(pw) > maxVerifyBytes {
		return VerifyResult{}, nil // never a real password; skip the hash work
	}
	ok, needsUpgrade, err := pwhash.VerifyContext(ctx, pw, encoded)
	if err != nil {
		if errors.Is(err, pwhash.ErrBusy) {
			return VerifyResult{}, authkit.WrapError(authkit.CodeBusy, "password verify busy", err)
		}
		if errors.Is(err, pwhash.ErrParamsTooLarge) {
			return VerifyResult{}, authkit.WrapError(authkit.CodeInternal, "unsafe hash params", err)
		}
		return VerifyResult{}, authkit.WrapError(authkit.CodeInternal, "verify failed", err)
	}
	return VerifyResult{OK: ok, NeedsUpgrade: needsUpgrade}, nil
}

// maxVerifyBytes bounds the candidate password Verify will hash.
const maxVerifyBytes = 1024

// DummyVerify spends one password verification's worth of time. Call it when the
// identifier matches no account (or the account has no hash), so the response
// time does not reveal which usernames exist. The result is always discarded.
func (s *Service) DummyVerify(ctx context.Context, pw string) error {
	if len(pw) > maxVerifyBytes {
		pw = pw[:maxVerifyBytes]
	}
	if err := pwhash.DummyVerify(ctx, pw); err != nil {
		if errors.Is(err, pwhash.ErrBusy) {
			return authkit.WrapError(authkit.CodeBusy, "password verify busy", err)
		}
		return authkit.WrapError(authkit.CodeInternal, "verify failed", err)
	}
	return nil
}

// CheckExpired returns CodePasswordExpired when EnforcePasswordExpire and expireAt is past.
func (s *Service) CheckExpired(expireAt *time.Time) error {
	if !s.policy.EnforcePasswordExpire || expireAt == nil || expireAt.IsZero() {
		return nil
	}
	if !expireAt.After(s.clock.Now()) {
		return authkit.NewError(authkit.CodePasswordExpired, "password expired")
	}
	return nil
}

// MaybeUpgrade returns a new hash when UpgradeHashOnLogin and NeedsUpgrade.
// It does not re-apply length policy: the password already verified successfully.
func (s *Service) MaybeUpgrade(ctx context.Context, pw string, vr VerifyResult) (newHash string, upgraded bool, err error) {
	if !s.policy.UpgradeHashOnLogin || !vr.OK || !vr.NeedsUpgrade {
		return "", false, nil
	}
	h, err := pwhash.HashContext(ctx, pw)
	if err != nil {
		if errors.Is(err, pwhash.ErrBusy) {
			return "", false, authkit.WrapError(authkit.CodeBusy, "password hash busy", err)
		}
		return "", false, authkit.WrapError(authkit.CodeInternal, "hash failed", err)
	}
	return h, true, nil
}

// FlowEnabled reports whether a named flow is enabled in Policy.
func (s *Service) FlowEnabled(name string) bool {
	for _, f := range s.policy.Flows {
		if f == name {
			return true
		}
	}
	return false
}

// ExpireAtFromNow returns Now+ExpireDays when ExpireDays > 0.
func (s *Service) ExpireAtFromNow() *time.Time {
	if s.policy.ExpireDays <= 0 {
		return nil
	}
	t := s.clock.Now().Add(time.Duration(s.policy.ExpireDays) * 24 * time.Hour)
	return &t
}
