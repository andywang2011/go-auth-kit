package memstore

import (
	"context"
	"strconv"
	"sync"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
)

// KV is an in-memory authkit.KV for unit tests.
type KV struct {
	mu      sync.Mutex
	strings map[string]entry
	zsets   map[string]map[string]float64
	clock   func() time.Time
	writes  uint64
}

type entry struct {
	val []byte
	exp time.Time // zero = no expiry
}

// NewKV returns an empty memory KV.
func NewKV() *KV {
	return &KV{
		strings: make(map[string]entry),
		zsets:   make(map[string]map[string]float64),
		clock:   time.Now,
	}
}

// SetClock overrides the clock (tests).
func (k *KV) SetClock(fn func() time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fn != nil {
		k.clock = fn
	}
}

func (k *KV) now() time.Time { return k.clock() }

// sweepEvery is how many writes pass between full scans for expired entries.
// Without it a key that is written once and never read again would stay in
// memory forever.
const sweepEvery = 1024

func (k *KV) maybeSweepLocked() {
	k.writes++
	if k.writes%sweepEvery != 0 {
		return
	}
	now := k.now()
	for key, e := range k.strings {
		if !e.exp.IsZero() && !e.exp.After(now) {
			delete(k.strings, key)
		}
	}
	for key, z := range k.zsets {
		if len(z) == 0 {
			delete(k.zsets, key)
		}
	}
}

func (k *KV) purgeLocked(key string) {
	e, ok := k.strings[key]
	if !ok {
		return
	}
	if !e.exp.IsZero() && !e.exp.After(k.now()) {
		delete(k.strings, key)
	}
}

// Get implements authkit.KV.
func (k *KV) Get(_ context.Context, key string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.purgeLocked(key)
	e, ok := k.strings[key]
	if !ok {
		return nil, nil
	}
	out := make([]byte, len(e.val))
	copy(out, e.val)
	return out, nil
}

// GetDel atomically reads and deletes key; an absent key returns (nil, nil).
func (k *KV) GetDel(_ context.Context, key string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.purgeLocked(key)
	e, ok := k.strings[key]
	if !ok {
		return nil, nil
	}
	delete(k.strings, key)
	return append([]byte(nil), e.val...), nil
}

// Set implements authkit.KV.
func (k *KV) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.maybeSweepLocked()
	v := make([]byte, len(value))
	copy(v, value)
	e := entry{val: v}
	if ttl > 0 {
		e.exp = k.now().Add(ttl)
	}
	k.strings[key] = e
	return nil
}

// SetNX implements authkit.KV.
func (k *KV) SetNX(_ context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.maybeSweepLocked()
	k.purgeLocked(key)
	if _, ok := k.strings[key]; ok {
		return false, nil
	}
	v := make([]byte, len(value))
	copy(v, value)
	e := entry{val: v}
	if ttl > 0 {
		e.exp = k.now().Add(ttl)
	}
	k.strings[key] = e
	return true, nil
}

// Del implements authkit.KV.
func (k *KV) Del(_ context.Context, keys ...string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, key := range keys {
		delete(k.strings, key)
		delete(k.zsets, key)
	}
	return nil
}

// IncrWithTTL atomically increments a counter and sets TTL on first create.
func (k *KV) IncrWithTTL(_ context.Context, key string, ttl time.Duration) (int64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.maybeSweepLocked()
	k.purgeLocked(key)
	e, ok := k.strings[key]
	var n int64
	if ok {
		n, _ = strconv.ParseInt(string(e.val), 10, 64)
	} else {
		e = entry{}
		if ttl > 0 {
			e.exp = k.now().Add(ttl)
		}
	}
	n++
	e.val = []byte(strconv.FormatInt(n, 10))
	// Keep existing expiry; only set on first create above.
	k.strings[key] = e
	return n, nil
}

// Expire implements authkit.KV.
func (k *KV) Expire(_ context.Context, key string, ttl time.Duration) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.purgeLocked(key)
	e, ok := k.strings[key]
	if !ok {
		return nil
	}
	if ttl > 0 {
		e.exp = k.now().Add(ttl)
	} else {
		e.exp = time.Time{}
	}
	k.strings[key] = e
	return nil
}

// ZAdd implements authkit.KV.
func (k *KV) ZAdd(_ context.Context, key string, score float64, member string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	z, ok := k.zsets[key]
	if !ok {
		z = make(map[string]float64)
		k.zsets[key] = z
	}
	z[member] = score
	return nil
}

// ZRem implements authkit.KV.
func (k *KV) ZRem(_ context.Context, key string, members ...string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	z, ok := k.zsets[key]
	if !ok {
		return nil
	}
	for _, m := range members {
		delete(z, m)
	}
	return nil
}

// ZRangeByScore implements authkit.KV.
func (k *KV) ZRangeByScore(_ context.Context, key string, minScore, maxScore float64) ([]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	z := k.zsets[key]
	var out []string
	for m, s := range z {
		if s >= minScore && s <= maxScore {
			out = append(out, m)
		}
	}
	return out, nil
}

// ZRemRangeByScore implements authkit.KV.
func (k *KV) ZRemRangeByScore(_ context.Context, key string, minScore, maxScore float64) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	z := k.zsets[key]
	for m, s := range z {
		if s >= minScore && s <= maxScore {
			delete(z, m)
		}
	}
	return nil
}

// HasTTL reports whether key currently has a non-zero expiry (tests).
func (k *KV) HasTTL(key string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.purgeLocked(key)
	e, ok := k.strings[key]
	return ok && !e.exp.IsZero()
}

var _ authkit.KV = (*KV)(nil)
