package authkit

import (
	"fmt"
	"time"
)

// Key prefixes. Every KV key this module writes starts with one of them, so
// two deployments (or the admin and member sides of one) can share one KV store
// without colliding. Presets use the subject-specific ones; a service given an
// empty prefix falls back to DefaultKeyPrefix.
const (
	DefaultKeyPrefix = "authkit:"
	AdminKeyPrefix   = "authkit:admin:"
	MemberKeyPrefix  = "authkit:member:"
)

// Subject kinds used by Policy presets and stored with sessions and tokens.
const (
	SubjectAdmin  = "admin"
	SubjectMember = "member"
)

// CaptchaMode selects when captcha is required.
type CaptchaMode string

// Captcha modes.
const (
	CaptchaAlways    CaptchaMode = "always"
	CaptchaThreshold CaptchaMode = "threshold"
)

// KVDegradeMode controls lockout behavior when the KV store fails.
type KVDegradeMode string

// KV degradation modes.
const (
	KVDegradeCaptchaOnly KVDegradeMode = "captcha_only"
	KVDegradeFailClosed  KVDegradeMode = "fail_closed"
)

// IndexFailureMode controls session index write failures.
type IndexFailureMode string

// Session index failure modes.
const (
	IndexFail       IndexFailureMode = "fail"
	IndexBestEffort IndexFailureMode = "best_effort"
)

// LogoutScope controls whether logout revokes one refresh family or all families.
type LogoutScope string

// Logout scopes.
const (
	LogoutAll    LogoutScope = "all"
	LogoutFamily LogoutScope = "family"
)

// TicketConsumeOrder controls MFA ticket consumption vs verification order.
type TicketConsumeOrder string

// MFA ticket consumption orders.
const (
	TicketVerifyFirst  TicketConsumeOrder = "verify_first"
	TicketConsumeFirst TicketConsumeOrder = "consume_first"
)

// KVErrorMode selects request-signature behavior when the nonce store fails.
type KVErrorMode string

// Websign nonce store failure modes.
const (
	KVErrorDeny  KVErrorMode = "deny"
	KVErrorAllow KVErrorMode = "allow"
)

// PasswordPolicy configures password rules.
type PasswordPolicy struct {
	// MinLen is the minimum Unicode rune count (default 8).
	MinLen int
	// MaxLen is the maximum Unicode rune count (default 64).
	MaxLen int
	// ExpireDays sets password expiry length after change (0 disables).
	ExpireDays int
	// CheckBreached makes password.Service reject passwords on the built-in
	// common-password list (password.CommonPasswords); inject a larger list with
	// password.Service.WithBlocklist.
	CheckBreached bool
	// RejectEmptyHash fails login when stored hash is empty (admin-strict default).
	RejectEmptyHash bool
	// EnforcePasswordExpire rejects login when password_expire_time is past.
	EnforcePasswordExpire bool
	// UpgradeHashOnLogin rehashes legacy/outdated hashes after successful verify.
	UpgradeHashOnLogin bool
	// Flows lists enabled password flows: "change", "forgot", "reset".
	Flows []string
}

// LockoutPolicy configures fail counters and locks.
type LockoutPolicy struct {
	// MaxFails locks after this many failures (LockAfter).
	MaxFails int
	// LockDuration is the TTL for fail counters and lock keys.
	LockDuration time.Duration
	// ByIP is retained for compatibility and has no effect on locking: the
	// account counter is always >= any account+IP counter, so the extra dimension
	// could never lock first. lockout.Service no longer writes it; Clear still
	// removes keys left by earlier versions when ByIP is set.
	ByIP bool
	// Scopes lists lockout subject namespaces (e.g. "login", "pwd_reset").
	Scopes []string
	// OnKVError selects behavior when the KV store errors (default fail_closed for AdminPolicy, captcha_only for MemberPolicy).
	// fail_closed: lockout.IsLocked reports locked=true on KV errors.
	// captcha_only: IsLocked reports locked=false with the error; callers must
	// require a captcha before evaluating credentials.
	OnKVError KVDegradeMode
	// KeyPrefix is the KV key prefix (e.g. AdminKeyPrefix or MemberKeyPrefix).
	KeyPrefix string
}

// CaptchaPolicy configures captcha gates.
type CaptchaPolicy struct {
	// Mode is always or threshold.
	Mode CaptchaMode
	// AfterFails triggers captcha after N failures when Mode=threshold.
	AfterFails int
}

// SessionPolicy configures access/refresh tokens and indexes.
type SessionPolicy struct {
	AccessTTL   time.Duration
	RefreshTTL  time.Duration
	IdleTimeout time.Duration
	// AbsoluteTimeout caps how long one access session lives in total, however
	// often it is touched (zero: no cap beyond AccessTTL per write).
	AbsoluteTimeout               time.Duration
	AccessTokenBytes              int
	RefreshTokenBytes             int
	RevokeRefreshOnLogout         bool
	RevokeRefreshOnPasswordChange bool
	RevalidateSubjectOnRefresh    bool
	IndexFailureMode              IndexFailureMode
	ReuseDetection                bool
	LogoutScope                   LogoutScope
	KeyPrefix                     string
	AllowBodyRefresh              bool
}

// MFAPolicy configures MFA behavior.
type MFAPolicy struct {
	Enforce                    bool
	Issuer                     string
	RecoveryCodeCount          int
	TicketTTL                  time.Duration
	TicketMaxFails             int
	TicketConsume              TicketConsumeOrder
	InvalidateRecoveryOnEnable bool
	FailClosedMissingTicket    bool
	TOTPEnabled                bool
	// MaxAttempts is the number of MFA codes evaluated per subject within
	// AttemptWindow (zero means 10). Further attempts return CodeAccountLocked
	// without checking the code; a successful verification resets the counter.
	MaxAttempts int
	// AttemptWindow is the TTL of the per-subject attempt counter (zero means 15m).
	AttemptWindow time.Duration
}

// RequestSignPolicy configures request signature verification.
type RequestSignPolicy struct {
	Disabled      bool // mirrors reqsign.Config.Disabled; the zero value verifies
	WindowSeconds int
	AllowLegacy   bool
	OnKVError     KVErrorMode
	KeyPrefix     string
}

// FederatedPolicy configures the one-time state of third-party login
// (federated.KVStateStore / KVBindTicketStore).
type FederatedPolicy struct {
	StateTTL  time.Duration
	KeyPrefix string
}

// Policy drives all auth-kit behavior differences between admin and member.
type Policy struct {
	Password    PasswordPolicy
	Lockout     LockoutPolicy
	Captcha     CaptchaPolicy
	Session     SessionPolicy
	MFA         MFAPolicy
	RequestSign RequestSignPolicy
	Federated   FederatedPolicy
	Subject     string
}

// Validate reports a Policy that cannot work or whose mode strings are not
// ones this module knows. An unknown mode would silently fall into a default
// branch (for example a typo in OnKVError turning fail-closed into
// fail-open), so New refuses it. Zero values are fine: services apply defaults.
func (p Policy) Validate() error {
	if p.Subject == "" {
		return NewError(CodeInvalidParam, "Policy.Subject is required")
	}
	bad := func(field string, v any) error {
		return NewError(CodeInvalidParam, fmt.Sprintf("Policy.%s: unknown value %v", field, v))
	}
	switch p.Lockout.OnKVError {
	case "", KVDegradeCaptchaOnly, KVDegradeFailClosed:
	default:
		return bad("Lockout.OnKVError", p.Lockout.OnKVError)
	}
	switch p.Captcha.Mode {
	case "", CaptchaAlways, CaptchaThreshold:
	default:
		return bad("Captcha.Mode", p.Captcha.Mode)
	}
	switch p.Session.IndexFailureMode {
	case "", IndexFail, IndexBestEffort:
	default:
		return bad("Session.IndexFailureMode", p.Session.IndexFailureMode)
	}
	switch p.Session.LogoutScope {
	case "", LogoutAll, LogoutFamily:
	default:
		return bad("Session.LogoutScope", p.Session.LogoutScope)
	}
	switch p.MFA.TicketConsume {
	case "", TicketVerifyFirst, TicketConsumeFirst:
	default:
		return bad("MFA.TicketConsume", p.MFA.TicketConsume)
	}
	switch p.RequestSign.OnKVError {
	case "", KVErrorDeny, KVErrorAllow:
	default:
		return bad("RequestSign.OnKVError", p.RequestSign.OnKVError)
	}
	for name, d := range map[string]time.Duration{
		"Lockout.LockDuration": p.Lockout.LockDuration, "Session.AccessTTL": p.Session.AccessTTL,
		"Session.RefreshTTL": p.Session.RefreshTTL, "Session.IdleTimeout": p.Session.IdleTimeout,
		"Session.AbsoluteTimeout": p.Session.AbsoluteTimeout,
		"MFA.TicketTTL":           p.MFA.TicketTTL, "MFA.AttemptWindow": p.MFA.AttemptWindow,
		"Federated.StateTTL": p.Federated.StateTTL,
	} {
		if d < 0 {
			return NewError(CodeInvalidParam, fmt.Sprintf("Policy.%s must not be negative", name))
		}
	}
	if p.Password.MinLen > 0 && p.Password.MaxLen > 0 && p.Password.MinLen > p.Password.MaxLen {
		return NewError(CodeInvalidParam, "Policy.Password.MinLen exceeds MaxLen")
	}
	return nil
}
