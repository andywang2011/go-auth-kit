package federated

import (
	"context"
	"encoding/json"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
)

// BindTicket is issued when a federated login matches an existing account (for
// example by verified email) and the user must prove ownership before the
// identity is linked. Keep the target account in the ticket, server-side: the
// confirm step must not take it from the client.
type BindTicket struct {
	Provider    string `json:"provider"`
	ProviderSub string `json:"provider_sub"`
	Email       string `json:"email"`
	ProfileJSON string `json:"profile_json"`
	SubjectType string `json:"subject_type"`
}

// BindTicketStore keeps one-time bind tickets: Take returns a value at most once.
type BindTicketStore interface {
	Put(ctx context.Context, ticket string, t BindTicket, ttl time.Duration) error
	Take(ctx context.Context, ticket string) (*BindTicket, error)
}

// KVBindTicketStore is a BindTicketStore over authkit.KV. The KV must
// implement GetDel.
type KVBindTicketStore struct {
	KV     authkit.KV
	Prefix string // default authkit.DefaultKeyPrefix
}

var _ BindTicketStore = (*KVBindTicketStore)(nil)

func (s *KVBindTicketStore) key(ticket string) string {
	return prefixOr(s.Prefix) + "bind_ticket:" + ticket
}

// Put stores a bind ticket for ttl.
func (s *KVBindTicketStore) Put(ctx context.Context, ticket string, t BindTicket, ttl time.Duration) error {
	if !validOpaque(ticket) {
		return authkit.NewError(authkit.CodeInvalidParam, "federated: ticket must be 16-128 URL-safe characters")
	}
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return s.KV.Set(ctx, s.key(ticket), b, ttl)
}

// Take returns and deletes a bind ticket. An unknown, expired, already taken
// or malformed ticket returns (nil, nil).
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
