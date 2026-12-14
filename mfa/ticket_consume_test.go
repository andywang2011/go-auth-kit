package mfa_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/store/memstore"
	"github.com/pquerna/otp/totp"
)

func TestKVTicketConsumeLoserGetsExplicitError(t *testing.T) {
	store := &mfa.KVTicketStore{KV: memstore.NewKV(), Prefix: "authkit:admin:"}
	ctx := context.Background()
	ticket, err := store.Issue(ctx, "admin", 9, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const n = 20
	var wg sync.WaitGroup
	var mu sync.Mutex
	var wins, gone int
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := store.Consume(ctx, ticket)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && p != nil:
				wins++
			case errors.Is(err, mfa.ErrTicketGone) && p == nil:
				gone++
			}
		}()
	}
	wg.Wait()
	if wins != 1 || gone != n-1 {
		t.Fatalf("wins=%d gone=%d, want 1 and %d (every loser must get ErrTicketGone)", wins, gone, n-1)
	}
}

func TestKVTicketConsumeUnknownTicketIsError(t *testing.T) {
	store := &mfa.KVTicketStore{KV: memstore.NewKV()}
	p, err := store.Consume(context.Background(), "does-not-exist")
	if p != nil || !errors.Is(err, mfa.ErrTicketGone) {
		t.Fatalf("p=%v err=%v, want ErrTicketGone", p, err)
	}
}

// emptyConsumeStore mimics a third-party store whose Consume reports "nothing" as (nil, nil).
type emptyConsumeStore struct{ mfa.TicketStore }

func (emptyConsumeStore) Consume(context.Context, string) (*mfa.TicketPayload, error) {
	return nil, nil
}

func TestVerifyTicketNilConsumeDoesNotAuthenticate(t *testing.T) {
	for _, order := range []authkit.TicketConsumeOrder{authkit.TicketVerifyFirst, authkit.TicketConsumeFirst} {
		t.Run(string(order), func(t *testing.T) {
			kv := memstore.NewKV()
			db := memstore.NewStore()
			p := authkit.MemberPolicy().MFA
			p.TicketConsume = order
			inner := &mfa.KVTicketStore{KV: kv}
			svc := mfa.New(p, mfa.NewMemTotp(db), mfa.NewMemRecovery(db), emptyConsumeStore{inner}, testCipher(t), mfa.StaticPolicy{}, kv, "authkit:member:")
			ctx := context.Background()
			_, secret, err := svc.Setup(ctx, "member", 5, "u")
			if err != nil {
				t.Fatal(err)
			}
			ticket, err := inner.Issue(ctx, "member", 5, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			code, _ := totp.GenerateCode(secret, time.Now())
			st, id, err := svc.VerifyTicket(ctx, ticket, code)
			if err == nil {
				t.Fatalf("VerifyTicket authenticated subject %s/%d although Consume returned nothing", st, id)
			}
		})
	}
}
