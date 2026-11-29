package federated

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
)

// KVStateStore stores OAuth state in authkit.KV.
type KVStateStore struct {
	KV     authkit.KV
	Prefix string
}

func (s *KVStateStore) key(state string) string {
	p := s.Prefix
	if p == "" {
		p = "pro:web:"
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
	raw, err := s.KV.Get(ctx, s.key(state))
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	_ = s.KV.Del(ctx, s.key(state))
	var p StatePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// KVBindTicketStore stores bind tickets in KV.
type KVBindTicketStore struct {
	KV     authkit.KV
	Prefix string
}

func (s *KVBindTicketStore) key(ticket string) string {
	p := s.Prefix
	if p == "" {
		p = "pro:web:"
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
	raw, err := s.KV.Get(ctx, s.key(ticket))
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	_ = s.KV.Del(ctx, s.key(ticket))
	var t BindTicket
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, err
	}
	return &t, nil
}
