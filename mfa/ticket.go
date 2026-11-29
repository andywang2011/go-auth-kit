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

func (s *KVTicketStore) key(ticket string) string {
	p := s.Prefix
	if p == "" {
		p = "pro:web:"
	}
	return fmt.Sprintf("%smfa_ticket:%s", p, ticket)
}

func (s *KVTicketStore) usedKey(ticket string) string {
	p := s.Prefix
	if p == "" {
		p = "pro:web:"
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

// Consume gets and deletes a ticket.
func (s *KVTicketStore) Consume(ctx context.Context, ticket string) (*TicketPayload, error) {
	ok, err := s.KV.SetNX(ctx, s.usedKey(ticket), []byte("1"), 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	p, err := s.Get(ctx, ticket)
	if err != nil || p == nil {
		return p, err
	}
	_ = s.KV.Del(ctx, s.key(ticket))
	return p, nil
}
