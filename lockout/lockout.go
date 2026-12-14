package lockout

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
)

// Service implements failure-based captcha gating and temporary locks.
type Service struct {
	kv         authkit.KV
	policy     authkit.LockoutPolicy
	captcha    authkit.CaptchaPolicy
	afterFails int
}

// New constructs a lockout Service.
func New(kv authkit.KV, lock authkit.LockoutPolicy, captcha authkit.CaptchaPolicy) *Service {
	if lock.MaxFails <= 0 {
		lock.MaxFails = 5
	}
	if lock.LockDuration <= 0 {
		lock.LockDuration = 15 * time.Minute
	}
	if lock.RedisDegrade == "" {
		lock.RedisDegrade = authkit.RedisDegradeCaptchaOnly
	}
	if lock.KeyPrefix == "" {
		lock.KeyPrefix = authkit.DefaultKeyPrefix
	}
	after := captcha.AfterFails
	if after <= 0 {
		after = 3
	}
	return &Service{kv: kv, policy: lock, captcha: captcha, afterFails: after}
}

// normID folds an identifier to the form the account lookup is likely to use,
// so "Alice" and "alice " share one counter and rotating case cannot dodge the
// lock; an over-long value is hashed to keep keys bounded.
func normID(identifier string) string {
	id := strings.ToLower(strings.TrimSpace(identifier))
	if len(id) > 128 {
		sum := sha256.Sum256([]byte(id))
		return "h:" + hex.EncodeToString(sum[:])
	}
	return id
}

func (s *Service) failKey(subject, identifier string) string {
	identifier = normID(identifier)
	return fmt.Sprintf("%sfail:%s:%s", s.policy.KeyPrefix, subject, identifier)
}

func (s *Service) lockKey(subject, identifier string) string {
	identifier = normID(identifier)
	return fmt.Sprintf("%slock:%s:%s", s.policy.KeyPrefix, subject, identifier)
}

func (s *Service) ipFailKey(subject, identifier, ip string) string {
	identifier = normID(identifier)
	return fmt.Sprintf("%sfail:%s:%s:%s", s.policy.KeyPrefix, subject, identifier, ip)
}

// IsLocked reports whether subject+identifier is locked.
//
// On a KV error the error is always returned. With RedisDegradeFailClosed the
// result is locked=true; with RedisDegradeCaptchaOnly it is locked=false and the
// caller must require a captcha before evaluating credentials. A nil KV disables
// lockout and returns (false, nil).
func (s *Service) IsLocked(ctx context.Context, subject, identifier string) (bool, error) {
	if s.kv == nil {
		return false, nil
	}
	v, err := s.kv.Get(ctx, s.lockKey(subject, identifier))
	if err != nil {
		return s.policy.RedisDegrade == authkit.RedisDegradeFailClosed, err
	}
	return len(v) > 0, nil
}

// FailCount returns the current failure count.
func (s *Service) FailCount(ctx context.Context, subject, identifier string) (int, error) {
	if s.kv == nil {
		return 0, nil
	}
	v, err := s.kv.Get(ctx, s.failKey(subject, identifier))
	if err != nil {
		return 0, err
	}
	if len(v) == 0 {
		return 0, nil
	}
	n, convErr := strconv.Atoi(string(v))
	if convErr != nil {
		return 0, fmt.Errorf("lockout: corrupt failure counter: %w", convErr)
	}
	return n, nil
}

// RecordFailure increments the account counter atomically (IncrWithTTL) and locks
// at MaxFails. KV errors are returned; callers apply Policy.RedisDegrade.
// ip is accepted for API compatibility and no longer written (see LockoutPolicy.ByIP).
func (s *Service) RecordFailure(ctx context.Context, subject, identifier, ip string) error {
	_ = ip
	if s.kv == nil {
		return nil
	}
	window := s.policy.LockDuration
	n, err := s.kv.IncrWithTTL(ctx, s.failKey(subject, identifier), window)
	if err != nil {
		return err
	}
	if int(n) >= s.policy.MaxFails {
		return s.kv.Set(ctx, s.lockKey(subject, identifier), []byte("1"), window)
	}
	return nil
}

func (s *Service) attemptKey(subject, identifier string, slot int) string {
	identifier = normID(identifier)
	return fmt.Sprintf("%sattempt:%s:%s:%d", s.policy.KeyPrefix, subject, identifier, slot)
}

// Attempt is one reserved slot of the failure budget.
type Attempt struct {
	kv  authkit.KV
	key string
}

// Release gives the slot back. Call it only when no credential was compared
// (for example the password hasher was busy). It is safe on a nil Attempt.
func (a *Attempt) Release(ctx context.Context) error {
	if a == nil || a.kv == nil {
		return nil
	}
	return a.kv.Del(ctx, a.key)
}

// ReserveAttempt atomically takes one of MaxFails attempts before a credential
// is compared, so a concurrent burst cannot guess more often than the policy
// allows. (nil, nil) means the budget is spent. Each slot expires after
// LockDuration; Clear frees them all. KV errors are returned; callers apply
// Policy.RedisDegrade.
func (s *Service) ReserveAttempt(ctx context.Context, subject, identifier string) (*Attempt, error) {
	if s.kv == nil {
		return &Attempt{}, nil
	}
	for slot := 1; slot <= s.policy.MaxFails; slot++ {
		key := s.attemptKey(subject, identifier, slot)
		ok, err := s.kv.SetNX(ctx, key, []byte("1"), s.policy.LockDuration)
		if err != nil {
			return nil, err
		}
		if ok {
			return &Attempt{kv: s.kv, key: key}, nil
		}
	}
	return nil, nil
}

// Clear removes fail counters, lock and attempt keys, including account+IP counters
// written by earlier versions when Policy.ByIP is set.
func (s *Service) Clear(ctx context.Context, subject, identifier, ip string) error {
	if s.kv == nil {
		return nil
	}
	keys := []string{s.failKey(subject, identifier), s.lockKey(subject, identifier)}
	for slot := 1; slot <= s.policy.MaxFails; slot++ {
		keys = append(keys, s.attemptKey(subject, identifier, slot))
	}
	if s.policy.ByIP && ip != "" {
		keys = append(keys, s.ipFailKey(subject, identifier, ip))
	}
	return s.kv.Del(ctx, keys...)
}

// RequiresCaptcha reports whether captcha is required before the next attempt.
// A KV error always returns (true, err) regardless of RedisDegrade.
func (s *Service) RequiresCaptcha(ctx context.Context, subject, identifier string) (bool, error) {
	if s.captcha.Mode == authkit.CaptchaAlways {
		return true, nil
	}
	if s.kv == nil {
		return false, nil
	}
	n, err := s.FailCount(ctx, subject, identifier)
	if err != nil {
		return true, err
	}
	return n >= s.afterFails, nil
}
