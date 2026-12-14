package redisstore

import (
	"context"
	"errors"
	"strconv"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/redis/go-redis/v9"
)

// KV implements authkit.KV on top of go-redis.
type KV struct {
	rdb redis.Cmdable
}

// NewKV wraps a go-redis client/cluster/universal client.
func NewKV(rdb redis.Cmdable) *KV {
	return &KV{rdb: rdb}
}

var incrWithTTL = redis.NewScript(`
local n = redis.call("INCR", KEYS[1])
if n == 1 or redis.call("PTTL", KEYS[1]) == -1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return n
`)

// Get implements authkit.KV.
func (k *KV) Get(ctx context.Context, key string) ([]byte, error) {
	b, err := k.rdb.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	return b, err
}

// GetDel atomically reads and deletes key (Redis GETDEL, Redis >= 6.2) so a
// single-use value can be consumed by exactly one caller. An absent key returns
// (nil, nil); redis.Nil is never surfaced as an error.
func (k *KV) GetDel(ctx context.Context, key string) ([]byte, error) {
	b, err := k.rdb.GetDel(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	return b, err
}

// Set implements authkit.KV.
func (k *KV) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	return k.rdb.Set(ctx, key, value, ttl).Err()
}

// SetNX implements authkit.KV.
func (k *KV) SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	return k.rdb.SetNX(ctx, key, value, ttl).Result()
}

// Del implements authkit.KV.
func (k *KV) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil // DEL with no key is a Redis error
	}
	return k.rdb.Del(ctx, keys...).Err()
}

// IncrWithTTL atomically increments and sets TTL on first create (Lua).
func (k *KV) IncrWithTTL(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	ms := ttl.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	n, err := incrWithTTL.Run(ctx, k.rdb, []string{key}, ms).Int64()
	return n, err
}

// Expire implements authkit.KV.
func (k *KV) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if ttl <= 0 {
		return nil // EXPIRE with a non-positive ttl would delete the key
	}
	return k.rdb.Expire(ctx, key, ttl).Err()
}

// ZAdd implements authkit.KV.
func (k *KV) ZAdd(ctx context.Context, key string, score float64, member string) error {
	return k.rdb.ZAdd(ctx, key, redis.Z{Score: score, Member: member}).Err()
}

// ZRem implements authkit.KV.
func (k *KV) ZRem(ctx context.Context, key string, members ...string) error {
	if len(members) == 0 {
		return nil
	}
	ifs := make([]interface{}, len(members))
	for i, m := range members {
		ifs[i] = m
	}
	return k.rdb.ZRem(ctx, key, ifs...).Err()
}

// ZRangeByScore implements authkit.KV.
func (k *KV) ZRangeByScore(ctx context.Context, key string, minScore, maxScore float64) ([]string, error) {
	return k.rdb.ZRangeByScore(ctx, key, &redis.ZRangeBy{
		Min: formatFloat(minScore),
		Max: formatFloat(maxScore),
	}).Result()
}

// ZRemRangeByScore implements authkit.KV.
func (k *KV) ZRemRangeByScore(ctx context.Context, key string, minScore, maxScore float64) error {
	return k.rdb.ZRemRangeByScore(ctx, key, formatFloat(minScore), formatFloat(maxScore)).Err()
}

func formatFloat(f float64) string {
	return strconv.FormatFloat(f, 'f', -1, 64)
}

var _ authkit.KV = (*KV)(nil)

// Compile-time guarantee that KV offers the atomic read-and-delete the apps'
// single-use ticket stores type-assert for.
var _ interface {
	GetDel(ctx context.Context, key string) ([]byte, error)
} = (*KV)(nil)
