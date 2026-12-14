package token

import (
	"context"
	"errors"
	"sync"
	"time"
)

// RevocationStore tracks revoked JWT IDs (jti). Implementations may use Redis,
// memory, or a database. Callers inject the store via Config.
type RevocationStore interface {
	// IsRevoked reports whether jti has been revoked.
	IsRevoked(ctx context.Context, jti string) (bool, error)
	// Revoke marks jti as revoked for at least ttl.
	Revoke(ctx context.Context, jti string, ttl time.Duration) error
}

const (
	maxMemoryRevocation  = 30 * 24 * time.Hour
	maxMemoryRevocations = 1 << 20
)

// ErrRevocationStoreFull is returned by MemoryRevocationStore.Revoke when it
// holds the maximum number of live revocations. Use a shared store (Redis) at
// that scale.
var ErrRevocationStoreFull = errors.New("token: memory revocation store is full")

// MemoryRevocationStore is an in-memory RevocationStore for tests and single-process use.
type MemoryRevocationStore struct {
	mu   sync.Mutex
	data map[string]time.Time // jti -> expiry (zero = never)
}

// NewMemoryRevocationStore returns an empty memory store.
func NewMemoryRevocationStore() *MemoryRevocationStore {
	return &MemoryRevocationStore{data: make(map[string]time.Time)}
}

// IsRevoked implements RevocationStore.
func (s *MemoryRevocationStore) IsRevoked(ctx context.Context, jti string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if jti == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.data[jti]
	if !ok {
		return false, nil
	}
	if !exp.IsZero() && time.Now().After(exp) {
		delete(s.data, jti)
		return false, nil
	}
	return true, nil
}

// Revoke implements RevocationStore.
func (s *MemoryRevocationStore) Revoke(ctx context.Context, jti string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if jti == "" {
		return nil
	}
	// A revocation must outlive the token it kills; a non-positive ttl means
	// "as long as any token could be valid", capped so memory stays bounded.
	if ttl <= 0 || ttl > maxMemoryRevocation {
		ttl = maxMemoryRevocation
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.data) >= maxMemoryRevocations {
		for k, exp := range s.data { // drop expired entries before refusing
			if now.After(exp) {
				delete(s.data, k)
			}
		}
		if len(s.data) >= maxMemoryRevocations {
			return ErrRevocationStoreFull
		}
	}
	s.data[jti] = now.Add(ttl)
	return nil
}
