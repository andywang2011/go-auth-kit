package federated

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
)

// ErrAtomicKVRequired is returned by Take when the KV cannot read and delete in
// one step: a Get followed by Del would hand a single-use value to every
// concurrent caller.
var ErrAtomicKVRequired = authkit.NewError(authkit.CodeBusy, "federated: KV must implement GetDel")

type getDeleter interface {
	GetDel(ctx context.Context, key string) ([]byte, error)
}

// validOpaque accepts the URL-safe/hex strings this package issues (state,
// ticket), bounded in length, so a caller-supplied value never becomes an
// arbitrary KV key.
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

func takeOnce(ctx context.Context, kv authkit.KV, key string) ([]byte, error) {
	g, ok := kv.(getDeleter)
	if !ok {
		return nil, ErrAtomicKVRequired
	}
	return g.GetDel(ctx, key)
}

// KVStateStore stores OAuth state in authkit.KV. The KV must implement GetDel.
type KVStateStore struct {
	KV     authkit.KV
	Prefix string
}

func (s *KVStateStore) key(state string) string {
	p := s.Prefix
	if p == "" {
		p = authkit.DefaultKeyPrefix
	}
	return fmt.Sprintf("%soauth:state:%s", p, state)
}

// Put stores state.
func (s *KVStateStore) Put(ctx context.Context, state string, p StatePayload, ttl time.Duration) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.KV.Set(ctx, s.key(state), b, ttl)
}

// Take gets and deletes state (one-time).
func (s *KVStateStore) Take(ctx context.Context, state string) (*StatePayload, error) {
	if !validOpaque(state) {
		return nil, nil
	}
	raw, err := takeOnce(ctx, s.KV, s.key(state))
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var p StatePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// KVBindTicketStore stores bind tickets in KV. The KV must implement GetDel.
type KVBindTicketStore struct {
	KV     authkit.KV
	Prefix string
}

func (s *KVBindTicketStore) key(ticket string) string {
	p := s.Prefix
	if p == "" {
		p = authkit.DefaultKeyPrefix
	}
	return fmt.Sprintf("%sbind_ticket:%s", p, ticket)
}

// Put stores a bind ticket.
func (s *KVBindTicketStore) Put(ctx context.Context, ticket string, t BindTicket, ttl time.Duration) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return s.KV.Set(ctx, s.key(ticket), b, ttl)
}

// Take consumes a bind ticket.
func (s *KVBindTicketStore) Take(ctx context.Context, ticket string) (*BindTicket, error) {
	if !validOpaque(ticket) {
		return nil, nil
	}
	raw, err := takeOnce(ctx, s.KV, s.key(ticket))
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var t BindTicket
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, err
	}
	return &t, nil
}
