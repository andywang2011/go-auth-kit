package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
)

// Data is the opaque session payload stored as JSON.
type Data struct {
	SubjectType string         `json:"subject_type"`
	SubjectID   int64          `json:"subject_id"`
	FamilyID    string         `json:"family_id,omitempty"`
	LastActive  time.Time      `json:"last_active"`
	Profile     map[string]any `json:"profile,omitempty"`
	Legacy      bool           `json:"-"`
}

// LegacyStore bridges one access-TTL of reads/deletes to old raw-token keys.
type LegacyStore interface {
	Get(ctx context.Context, subjectType, rawToken string) (*Data, error)
	Delete(ctx context.Context, subjectType, rawToken string) error
	RevokeAll(ctx context.Context, subjectType string, subjectID int64) error
}

// Option customizes a Service.
type Option func(*Service)

// Service stores access sessions in KV.
type Service struct {
	kv          authkit.KV
	policy      authkit.SessionPolicy
	clock       authkit.Clock
	log         authkit.Logger
	legacy      LegacyStore
	legacyUntil time.Time
}

// New constructs a session Service.
func New(kv authkit.KV, policy authkit.SessionPolicy, clock authkit.Clock, log authkit.Logger, opts ...Option) *Service {
	if clock == nil {
		clock = authkit.SystemClock{}
	}
	if log == nil {
		log = authkit.NopLogger{}
	}
	if policy.KeyPrefix == "" {
		policy.KeyPrefix = "pro:web:"
	}
	if policy.AccessTTL <= 0 {
		policy.AccessTTL = time.Hour
	}
	if policy.AccessTokenBytes <= 0 {
		policy.AccessTokenBytes = 50
	}
	if policy.IndexFailureMode == "" {
		policy.IndexFailureMode = authkit.IndexBestEffort
	}
	svc := &Service{kv: kv, policy: policy, clock: clock, log: log}
	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}
	return svc
}

// WithLegacy enables a temporary fallback to legacy raw-token session keys.
func WithLegacy(store LegacyStore, until time.Time) Option {
	return func(s *Service) {
		s.legacy = store
		s.legacyUntil = until
	}
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b)[:n], nil
}

// Save stores a session under sha256(token) and indexes it in a ZSET.
func (s *Service) Save(ctx context.Context, rawToken string, data Data, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = s.policy.AccessTTL
	}
	if data.LastActive.IsZero() {
		data.LastActive = s.clock.Now()
	}
	b, err := json.Marshal(data)
	if err != nil {
		return authkit.WrapError(authkit.CodeInternal, "marshal session", err)
	}
	th := HashToken(rawToken)
	key := tokenKey(s.policy.KeyPrefix, data.SubjectType, th)
	if data.SubjectID == 0 {
		return s.kv.Set(ctx, key, b, ttl)
	}
	idx := indexKey(s.policy.KeyPrefix, data.SubjectType, data.SubjectID)
	exp := float64(s.clock.Now().Add(ttl).Unix())
	_ = s.kv.ZRemRangeByScore(ctx, idx, 0, float64(s.clock.Now().Unix()))
	if err := s.kv.ZAdd(ctx, idx, exp, th); err != nil {
		s.log.Warn("session index zadd failed", "err", err, "subject_id", data.SubjectID)
		if s.policy.IndexFailureMode == authkit.IndexFail {
			return err
		}
		return s.kv.Set(ctx, key, b, ttl)
	}
	if err := s.kv.Set(ctx, key, b, ttl); err != nil {
		_ = s.kv.ZRem(ctx, idx, th)
		return err
	}
	_ = s.kv.Expire(ctx, idx, ttl+24*time.Hour)
	return nil
}

// Issue creates a new access token and saves the session.
func (s *Service) Issue(ctx context.Context, data Data) (rawToken string, err error) {
	rawToken, err = randomToken(s.policy.AccessTokenBytes)
	if err != nil {
		return "", authkit.WrapError(authkit.CodeInternal, "generate access token", err)
	}
	if err := s.Save(ctx, rawToken, data, s.policy.AccessTTL); err != nil {
		return "", err
	}
	return rawToken, nil
}

// Get loads a session by raw access token.
func (s *Service) Get(ctx context.Context, subjectType, rawToken string) (*Data, error) {
	th := HashToken(rawToken)
	raw, err := s.kv.Get(ctx, tokenKey(s.policy.KeyPrefix, subjectType, th))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		if !s.legacyActive() {
			return nil, nil
		}
		data, err := s.legacy.Get(ctx, subjectType, rawToken)
		if err != nil {
			s.log.Warn("legacy session get failed", "err", err, "subject_type", subjectType)
			return nil, nil
		}
		if data != nil {
			data.Legacy = true
			if s.policy.IdleTimeout > 0 {
				if data.LastActive.IsZero() || s.clock.Now().Sub(data.LastActive) > s.policy.IdleTimeout {
					_ = s.Delete(ctx, subjectType, rawToken)
					return nil, authkit.NewError(authkit.CodeTokenExpired, "idle timeout")
				}
			}
		}
		return data, nil
	}
	var data Data
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, authkit.WrapError(authkit.CodeInternal, "unmarshal session", err)
	}
	if s.policy.IdleTimeout > 0 {
		if data.LastActive.IsZero() || s.clock.Now().Sub(data.LastActive) > s.policy.IdleTimeout {
			_ = s.Delete(ctx, subjectType, rawToken)
			return nil, authkit.NewError(authkit.CodeTokenExpired, "idle timeout")
		}
	}
	return &data, nil
}

// Peek reads the stored session for rawToken without applying the idle timeout
// and without deleting or touching anything. It is meant for logout paths that
// must learn the subject (and family) of an access token even when that token
// has already gone idle, before Get or Delete removes it. Never use it to
// authenticate a request: an idle-expired session is returned as-is.
// A missing token returns (nil, nil).
func (s *Service) Peek(ctx context.Context, subjectType, rawToken string) (*Data, error) {
	raw, err := s.kv.Get(ctx, tokenKey(s.policy.KeyPrefix, subjectType, HashToken(rawToken)))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		if !s.legacyActive() {
			return nil, nil
		}
		data, err := s.legacy.Get(ctx, subjectType, rawToken)
		if err != nil {
			return nil, err
		}
		if data != nil {
			data.Legacy = true
		}
		return data, nil
	}
	var data Data
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, authkit.WrapError(authkit.CodeInternal, "unmarshal session", err)
	}
	return &data, nil
}

// Touch updates last_active at most once per minute.
func (s *Service) Touch(ctx context.Context, subjectType, rawToken string, data *Data) error {
	if data == nil {
		return nil
	}
	if data.Legacy {
		return nil
	}
	now := s.clock.Now()
	if now.Sub(data.LastActive) < time.Minute {
		return nil
	}
	data.LastActive = now
	return s.Save(ctx, rawToken, *data, s.policy.AccessTTL)
}

// UpdateProfile rewrites the session profile while preserving identity fields.
func (s *Service) UpdateProfile(ctx context.Context, subjectType, rawToken string, profile map[string]any) error {
	data, err := s.Get(ctx, subjectType, rawToken)
	if err != nil {
		return err
	}
	if data == nil {
		return authkit.ErrNotFound
	}
	data.Profile = profile
	return s.Save(ctx, rawToken, *data, s.policy.AccessTTL)
}

// Delete removes one access session.
func (s *Service) Delete(ctx context.Context, subjectType, rawToken string) error {
	th := HashToken(rawToken)
	key := tokenKey(s.policy.KeyPrefix, subjectType, th)
	raw, _ := s.kv.Get(ctx, key)
	if err := s.kv.Del(ctx, key); err != nil {
		// Keep the index entry so a retry can still find the token.
		return err
	}
	if s.legacyActive() {
		if err := s.legacy.Delete(ctx, subjectType, rawToken); err != nil {
			s.log.Warn("legacy session delete failed", "err", err, "subject_type", subjectType)
		}
	}
	if len(raw) == 0 {
		return nil
	}
	var data Data
	if err := json.Unmarshal(raw, &data); err == nil && data.SubjectID != 0 {
		_ = s.kv.ZRem(ctx, indexKey(s.policy.KeyPrefix, data.SubjectType, data.SubjectID), th)
	}
	return nil
}

// DeleteByHash removes a session by its token hash and de-indexes it.
func (s *Service) DeleteByHash(ctx context.Context, subjectType string, subjectID int64, tokenHash string) error {
	_ = s.kv.Del(ctx, tokenKey(s.policy.KeyPrefix, subjectType, tokenHash))
	if subjectID != 0 {
		_ = s.kv.ZRem(ctx, indexKey(s.policy.KeyPrefix, subjectType, subjectID), tokenHash)
	}
	return nil
}

// ListTokenHashes returns active token hashes for a subject (ZSET members).
func (s *Service) ListTokenHashes(ctx context.Context, subjectType string, subjectID int64) ([]string, error) {
	idx := indexKey(s.policy.KeyPrefix, subjectType, subjectID)
	_ = s.kv.ZRemRangeByScore(ctx, idx, 0, float64(s.clock.Now().Unix()))
	return s.kv.ZRangeByScore(ctx, idx, float64(s.clock.Now().Unix()), 1e18)
}

// RevokeAll deletes all access sessions for a subject. Every token is attempted
// even after a failure; the first error is returned so callers never report a
// revocation as successful when an access token may still be valid.
func (s *Service) RevokeAll(ctx context.Context, subjectType string, subjectID int64) error {
	hashes, err := s.ListTokenHashes(ctx, subjectType, subjectID)
	if err != nil {
		return err
	}
	var first error
	idx := indexKey(s.policy.KeyPrefix, subjectType, subjectID)
	for _, th := range hashes {
		if err := s.kv.Del(ctx, tokenKey(s.policy.KeyPrefix, subjectType, th)); err != nil {
			if first == nil {
				first = err
			}
			// Keep the index entry so a retry can find and delete the token.
			continue
		}
		if err := s.kv.ZRem(ctx, idx, th); err != nil && first == nil {
			first = err
		}
	}
	if s.legacyActive() {
		if err := s.legacy.RevokeAll(ctx, subjectType, subjectID); err != nil {
			s.log.Warn("legacy session revoke-all failed", "err", err, "subject_type", subjectType, "subject_id", subjectID)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// AccessTTLSeconds returns ExpiresIn for token pairs.
func (s *Service) AccessTTLSeconds() int64 {
	return int64(s.policy.AccessTTL.Seconds())
}

func (s *Service) legacyActive() bool {
	return s.legacy != nil && !s.legacyUntil.IsZero() && s.clock.Now().Before(s.legacyUntil)
}
