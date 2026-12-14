package mfa

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
)

// KVTicketStore stores MFA tickets in authkit.KV.
type KVTicketStore struct {
	KV     authkit.KV
	Prefix string
}

// validTicket accepts only what Issue produces (32 hex chars). Anything else is
// not looked up, so a caller-supplied string never becomes an arbitrary KV key.
func validTicket(t string) bool {
	if len(t) != 32 {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *KVTicketStore) key(ticket string) string {
	p := s.Prefix
	if p == "" {
		p = authkit.DefaultKeyPrefix
	}
	return fmt.Sprintf("%smfa_ticket:%s", p, ticket)
}

func (s *KVTicketStore) usedKey(ticket string) string {
	p := s.Prefix
	if p == "" {
		p = authkit.DefaultKeyPrefix
	}
	return fmt.Sprintf("%smfa_ticket_used:%s", p, ticket)
}

// Issue creates a random ticket.
func (s *KVTicketStore) Issue(ctx context.Context, subjectType string, subjectID int64, ttl time.Duration) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	ticket := hex.EncodeToString(b)
	payload, _ := json.Marshal(TicketPayload{SubjectType: subjectType, SubjectID: subjectID})
	if err := s.KV.Set(ctx, s.key(ticket), payload, ttl); err != nil {
		return "", err
	}
	return ticket, nil
}

// Get peeks at a ticket without consuming.
func (s *KVTicketStore) Get(ctx context.Context, ticket string) (*TicketPayload, error) {
	if !validTicket(ticket) {
		return nil, nil
	}
	raw, err := s.KV.Get(ctx, s.key(ticket))
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var p TicketPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// Consume claims a ticket exactly once. The SetNX on the used-marker is the
// atomic gate: of any number of concurrent callers one gets the payload and
// every other caller, as well as callers with an unknown, expired or already
// consumed ticket, gets ErrTicketGone. It never returns (nil, nil).
func (s *KVTicketStore) Consume(ctx context.Context, ticket string) (*TicketPayload, error) {
	if !validTicket(ticket) {
		return nil, ErrTicketGone
	}
	p, err := s.Get(ctx, ticket)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, ErrTicketGone
	}
	ok, err := s.KV.SetNX(ctx, s.usedKey(ticket), []byte("1"), 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrTicketGone
	}
	if err := s.KV.Del(ctx, s.key(ticket)); err != nil {
		return nil, err
	}
	return p, nil
}

// ErrTicketGone is returned by Consume when the ticket does not exist, expired,
// or was already consumed by another caller.
var ErrTicketGone = authkit.NewError(authkit.CodeMFAInvalid, "mfa ticket missing or already used")
