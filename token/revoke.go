package token

import (
	"context"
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
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	s.mu.Lock()
	s.data[jti] = exp
	s.mu.Unlock()
	return nil
}
