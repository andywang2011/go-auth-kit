package federated

import (
	"context"

	authkit "github.com/andywang2011/go-auth-kit"
)

// ErrAtomicKVRequired is returned by Take when the KV cannot read and delete in
// one step: a Get followed by Del would hand a single-use value to every
// concurrent caller.
var ErrAtomicKVRequired = authkit.NewError(authkit.CodeBusy, "federated: KV must implement GetDel")

type getDeleter interface {
	GetDel(ctx context.Context, key string) ([]byte, error)
}

func takeOnce(ctx context.Context, kv authkit.KV, key string) ([]byte, error) {
	g, ok := kv.(getDeleter)
	if !ok {
		return nil, ErrAtomicKVRequired
	}
	return g.GetDel(ctx, key)
}

// validOpaque accepts the URL-safe or hex strings apps issue as state and
// ticket values, bounded in length, so a caller-supplied value never becomes
// an arbitrary KV key.
func validOpaque(v string) bool {
	if len(v) < 16 || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func prefixOr(p string) string {
	if p == "" {
		return authkit.DefaultKeyPrefix
	}
	return p
}
