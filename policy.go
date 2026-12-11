package authkit

import "time"

// Subject kinds used by Policy presets and AccountStore.
const (
	SubjectAdmin  = "admin"
	SubjectMember = "member"
)

// CaptchaMode selects when captcha is required.
type CaptchaMode string

const (
	CaptchaAlways    CaptchaMode = "always"
	CaptchaThreshold CaptchaMode = "threshold"
)

// RedisDegradeMode controls lockout behavior when Redis fails.
type RedisDegradeMode string

const (
	RedisDegradeCaptchaOnly RedisDegradeMode = "captcha_only"
	RedisDegradeFailClosed  RedisDegradeMode = "fail_closed"
)

// IndexFailureMode controls session index write failures.
type IndexFailureMode string

const (
	IndexFail       IndexFailureMode = "fail"
	IndexBestEffort IndexFailureMode = "best_effort"
)

// LogoutScope controls whether logout revokes one refresh family or all families.
type LogoutScope string

const (
	LogoutAll    LogoutScope = "all"
	LogoutFamily LogoutScope = "family"
)

// TicketConsumeOrder controls MFA ticket consumption vs verification order.
type TicketConsumeOrder string

const (
	TicketVerifyFirst   TicketConsumeOrder = "verify_first"
	TicketConsumeFirst  TicketConsumeOrder = "consume_first"
)

// ProvisionMode selects federated first-login account creation.
type ProvisionMode string

const (
	ProvisionPendingJIT    ProvisionMode = "pending_jit"
	ProvisionAutoRegister  ProvisionMode = "auto_register"
	ProvisionIdentityOnly  ProvisionMode = "identity_only"
)

// WebSignRedisErrorMode selects websign nonce store failure behavior.
type WebSignRedisErrorMode string

const (
	WebSignRedisDeny  WebSignRedisErrorMode = "deny"
	WebSignRedisAllow WebSignRedisErrorMode = "allow"
)

// PasswordPolicy configures password rules.
type PasswordPolicy struct {
	// MinLen is the minimum Unicode rune count (default 8).
	MinLen int
	// MaxLen is the maximum Unicode rune count (default 64).
	MaxLen int
	// RequireComplexity enables mixed character class checks when true.
	RequireComplexity bool
	// HistoryN rejects reuse of the last N password hashes (0 disables).
	HistoryN int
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
	// Window is reserved for sliding-window schemes; current impl uses LockDuration TTL.
	Window time.Duration
	// LockDuration is the TTL for fail counters and lock keys.
	LockDuration time.Duration
	// ByIP is retained for compatibility and has no effect on locking: the
	// account counter is always >= any account+IP counter, so the extra dimension
	// could never lock first. lockout.Service no longer writes it; Clear still
	// removes keys left by earlier versions when ByIP is set.
	ByIP bool
	// Scopes lists lockout subject namespaces (e.g. "login", "pwd_reset").
	Scopes []string
	// RedisDegrade selects behavior when Redis errors (default fail_closed for AdminPolicy, captcha_only for MemberPolicy).
	// fail_closed: lockout.IsLocked reports locked=true on KV errors.
	// captcha_only: IsLocked reports locked=false with the error; callers must
	// require a captcha before evaluating credentials.
	RedisDegrade RedisDegradeMode
	// KeyPrefix is the Redis key prefix (e.g. "pro:admin:" or "pro:web:").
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
	AccessTTL                     time.Duration
	RefreshTTL                    time.Duration
	IdleTimeout                   time.Duration
	MaxDevices                    int
	AccessTokenBytes              int
	RefreshTokenBytes             int
	RevokeRefreshOnLogout         bool
	RevokeRefreshOnPasswordChange bool
	RevalidateSubjectOnRefresh    bool
	ReloadProfileOnRefresh        bool
	IndexFailureMode              IndexFailureMode
	ReuseDetection                bool
	LogoutScope                   LogoutScope
	KeyPrefix                     string
	AllowBodyRefresh              bool
}

// MFAPolicy configures MFA behavior.
type MFAPolicy struct {
	Enforce                     bool
	Issuer                      string
	RecoveryCodeCount           int
	TicketTTL                   time.Duration
	TicketMaxFails              int
	TicketConsume               TicketConsumeOrder
	InvalidateRecoveryOnEnable  bool
	FailClosedMissingTicket     bool
	ApplyToFederatedLogin       bool
	TOTPEnabled                 bool
	// MaxAttempts is the number of MFA codes evaluated per subject within
	// AttemptWindow (zero means 10). Further attempts return CodeAccountLocked
	// without checking the code; a successful verification resets the counter.
	MaxAttempts int
	// AttemptWindow is the TTL of the per-subject attempt counter (zero means 15m).
	AttemptWindow time.Duration
}

// WebSignPolicy configures request signature verification.
type WebSignPolicy struct {
	Enabled       bool
	WindowSeconds int
	AllowLegacy   bool
	OnRedisError  WebSignRedisErrorMode
	KeyPrefix     string
}

// FederatedPolicy configures third-party login orchestration.
type FederatedPolicy struct {
	Provision             ProvisionMode
	BlockLastMethodUnbind bool
	ApplyMFA              bool
	StateTTL              time.Duration
	KeyPrefix             string
}

// Policy drives all auth-kit behavior differences between admin and member.
type Policy struct {
	Password  PasswordPolicy
	Lockout   LockoutPolicy
	Captcha   CaptchaPolicy
	Session   SessionPolicy
	MFA       MFAPolicy
	WebSign   WebSignPolicy
	Federated FederatedPolicy
	Subject   string
}

// AdminPolicy returns the stricter admin-facing defaults from SHARED_LIBS_DIFF.
func AdminPolicy() Policy {
	return Policy{
		Subject: SubjectAdmin,
		Password: PasswordPolicy{
			MinLen:                12,
			MaxLen:                64,
			RejectEmptyHash:       true,
			EnforcePasswordExpire: true,
			UpgradeHashOnLogin:    true,
			ExpireDays:            365,
			Flows:                 []string{"change"},
		},
		Lockout: LockoutPolicy{
			MaxFails:     5,
			LockDuration: 15 * time.Minute,
			ByIP:         false,
			Scopes:       []string{"login"},
			RedisDegrade: RedisDegradeFailClosed,
			KeyPrefix:    "pro:admin:",
		},
		Captcha: CaptchaPolicy{
			Mode:       CaptchaAlways,
			AfterFails: 1,
		},
		Session: SessionPolicy{
			AccessTTL:                     time.Hour,
			RefreshTTL:                    12 * time.Hour,
			IdleTimeout:                   30 * time.Minute,
			AccessTokenBytes:              50,
			RefreshTokenBytes:             64,
			RevokeRefreshOnLogout:         true,
			RevokeRefreshOnPasswordChange: true,
			RevalidateSubjectOnRefresh:    true,
			ReloadProfileOnRefresh:        true,
			IndexFailureMode:              IndexFail,
			ReuseDetection:                true,
			LogoutScope:                   LogoutAll,
			KeyPrefix:                     "pro:admin:",
			AllowBodyRefresh:              false,
		},
		MFA: MFAPolicy{
			Enforce:                    true,
			Issuer:                     "admin",
			RecoveryCodeCount:          10,
			TicketTTL:                  5 * time.Minute,
			TicketMaxFails:             5,
			TicketConsume:              TicketVerifyFirst,
			InvalidateRecoveryOnEnable: true,
			FailClosedMissingTicket:    true,
			ApplyToFederatedLogin:      true,
			TOTPEnabled:                true,
		},
		WebSign: WebSignPolicy{
			Enabled:       false,
			WindowSeconds: 300,
			AllowLegacy:   false,
			OnRedisError:  WebSignRedisDeny,
			KeyPrefix:     "pro:admin:",
		},
		Federated: FederatedPolicy{
			Provision:             ProvisionPendingJIT,
			BlockLastMethodUnbind: false,
			ApplyMFA:              true,
			StateTTL:              10 * time.Minute,
			KeyPrefix:             "pro:admin:",
		},
	}
}

// MemberPolicy returns member/app-facing defaults from SHARED_LIBS_DIFF.
func MemberPolicy() Policy {
	return Policy{
		Subject: SubjectMember,
		Password: PasswordPolicy{
			MinLen:                8,
			MaxLen:                64,
			RejectEmptyHash:       true,
			EnforcePasswordExpire: false,
			UpgradeHashOnLogin:    true,
			Flows:                 []string{"change", "forgot", "reset"},
		},
		Lockout: LockoutPolicy{
			MaxFails:     5,
			LockDuration: 15 * time.Minute,
			ByIP:         true,
			Scopes:       []string{"login", "pwd_reset"},
			RedisDegrade: RedisDegradeCaptchaOnly,
			KeyPrefix:    "pro:web:",
		},
		Captcha: CaptchaPolicy{
			Mode:       CaptchaThreshold,
			AfterFails: 3,
		},
		Session: SessionPolicy{
			AccessTTL:                     time.Hour,
			RefreshTTL:                    30 * 24 * time.Hour,
			IdleTimeout:                   0,
			AccessTokenBytes:              50,
			RefreshTokenBytes:             64,
			RevokeRefreshOnLogout:         true,
			RevokeRefreshOnPasswordChange: true,
			RevalidateSubjectOnRefresh:    true,
			ReloadProfileOnRefresh:        false,
			IndexFailureMode:              IndexBestEffort,
			ReuseDetection:                true,
			LogoutScope:                   LogoutFamily,
			KeyPrefix:                     "pro:web:",
			AllowBodyRefresh:              true,
		},
		MFA: MFAPolicy{
			Enforce:                    false,
			Issuer:                     "app",
			RecoveryCodeCount:          10,
			TicketTTL:                  5 * time.Minute,
			TicketMaxFails:             5,
			TicketConsume:              TicketVerifyFirst,
			InvalidateRecoveryOnEnable: true,
			FailClosedMissingTicket:    true,
			ApplyToFederatedLogin:      false,
			TOTPEnabled:                true,
		},
		WebSign: WebSignPolicy{
			Enabled:       true,
			WindowSeconds: 300,
			AllowLegacy:   false,
			OnRedisError:  WebSignRedisDeny,
			KeyPrefix:     "pro:web:",
		},
		Federated: FederatedPolicy{
			Provision:             ProvisionAutoRegister,
			BlockLastMethodUnbind: true,
			ApplyMFA:              false,
			StateTTL:              10 * time.Minute,
			KeyPrefix:             "pro:web:",
		},
	}
}
