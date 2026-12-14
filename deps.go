package authkit

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// Account is a minimal subject record returned by AccountStore.
type Account struct {
	ID                 int64
	Subject            string
	Username           string
	Email              string
	Phone              string
	PasswordHash       string
	PasswordExpireTime *time.Time
	Status             int // 1=active
	Disabled           bool
	Deleted            bool
	HasPassword        bool
	MFAEnabled         bool
	Profile            map[string]any
}

// String never prints the password hash or contact details, so an Account in a
// log line or error cannot leak them. GoString and LogValue follow it.
func (a Account) String() string {
	if a.ID == 0 && a.Subject == "" {
		return "authkit.Account{}"
	}
	return fmt.Sprintf("authkit.Account{ID:%d Subject:%q Status:%d Disabled:%t Deleted:%t}", a.ID, a.Subject, a.Status, a.Disabled, a.Deleted)
}

// GoString implements fmt.GoStringer.
func (a Account) GoString() string { return a.String() }

// LogValue implements slog.LogValuer.
func (a Account) LogValue() slog.Value { return slog.StringValue(a.String()) }

// AccountStore is the only business coupling point for account tables.
type AccountStore interface {
	FindByIdentifier(ctx context.Context, subject, identifier string) (*Account, error)
	FindByID(ctx context.Context, subject string, id int64) (*Account, error)
	UpdatePassword(ctx context.Context, subject string, id int64, hash string, expireAt *time.Time) error
	CreateFromProfile(ctx context.Context, subject string, profile map[string]any) (int64, error)
}

// Clock provides the current time (injectable for tests).
type Clock interface {
	Now() time.Time
}

// SystemClock uses time.Now.
type SystemClock struct{}

// Now returns the current time.
func (SystemClock) Now() time.Time { return time.Now() }

// Logger is a narrow logging port; implementations may no-op.
type Logger interface {
	Info(msg string, kv ...any)
	Warn(msg string, kv ...any)
	Error(msg string, kv ...any)
}

// NopLogger discards all log lines.
type NopLogger struct{}

// Info discards the line.
func (NopLogger) Info(string, ...any) {}

// Warn discards the line.
func (NopLogger) Warn(string, ...any) {}

// Error discards the line.
func (NopLogger) Error(string, ...any) {}

// LoginEvent is an audit sink payload.
type LoginEvent struct {
	SubjectType string
	Username    string
	Result      string // success | fail
	ReasonCode  string
	IP          string
	UA          string
	RequestID   string
	At          time.Time
}

// EventSink records login/security events (optional).
type EventSink interface {
	RecordLogin(ctx context.Context, ev LoginEvent) error
}

// NopEventSink discards events.
type NopEventSink struct{}

// RecordLogin discards the event.
func (NopEventSink) RecordLogin(context.Context, LoginEvent) error { return nil }

// CaptchaVerifier verifies a captcha challenge (application-provided).
type CaptchaVerifier interface {
	Verify(ctx context.Context, captchaKey, answer string) (bool, error)
}

// KV is a narrow key-value port used by lockout, session, MFA tickets, websign.
type KV interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error)
	Del(ctx context.Context, keys ...string) error
	IncrWithTTL(ctx context.Context, key string, ttl time.Duration) (int64, error)
	Expire(ctx context.Context, key string, ttl time.Duration) error
	ZAdd(ctx context.Context, key string, score float64, member string) error
	ZRem(ctx context.Context, key string, members ...string) error
	ZRangeByScore(ctx context.Context, key string, minScore, maxScore float64) ([]string, error)
	ZRemRangeByScore(ctx context.Context, key string, minScore, maxScore float64) error
}

// ErrNotFound is returned by stores when a row is missing.
var ErrNotFound = NewError(CodeNotFound, "not found")

// Deps aggregates injectable dependencies for Kit.
type Deps struct {
	Accounts AccountStore
	KV       KV
	Clock    Clock
	Logger   Logger
	Events   EventSink
	Captcha  CaptchaVerifier
}

// defaults fills nil optional deps.
func (d Deps) withDefaults() Deps {
	if d.Clock == nil {
		d.Clock = SystemClock{}
	}
	if d.Logger == nil {
		d.Logger = NopLogger{}
	}
	if d.Events == nil {
		d.Events = NopEventSink{}
	}
	return d
}
