package websign_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/store/memstore"
	"github.com/andywang2011/go-auth-kit/websign"
)

type countingKV struct {
	*memstore.KV
	setNX atomic.Int64
}

func (c *countingKV) SetNX(ctx context.Context, k string, v []byte, ttl time.Duration) (bool, error) {
	c.setNX.Add(1)
	return c.KV.SetNX(ctx, k, v, ttl)
}

func newOrderVerifier(kv authkit.KV, now time.Time) *websign.Verifier {
	return websign.New(websign.Config{
		Enabled:       true,
		WindowSeconds: 300,
		Secrets:       map[string][]string{"app1": {"sec"}},
	}, kv, fixedClock{now}, nil)
}

func TestForgedSignatureDoesNotBurnNonce(t *testing.T) {
	kv := &countingKV{KV: memstore.NewKV()}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	v := newOrderVerifier(kv, now)

	const nonce = "nonce-forged-0001"
	forged := baseReq(now.Unix(), nonce, "00"+"deadbeef")
	if err := v.Verify(context.Background(), forged); authkit.CodeOf(err) != authkit.CodeWebSignInvalid {
		t.Fatalf("forged: err=%v, want CodeWebSignInvalid", err)
	}
	if n := kv.setNX.Load(); n != 0 {
		t.Fatalf("forged signature reached the nonce store %d time(s), want 0", n)
	}

	good := baseReq(now.Unix(), nonce, "")
	good.Sign = websign.SignV2("sec", good)
	if err := v.Verify(context.Background(), good); err != nil {
		t.Fatalf("genuine request with the same nonce rejected after a forged one: %v", err)
	}
	if err := v.Verify(context.Background(), good); authkit.CodeOf(err) != authkit.CodeWebSignReplay {
		t.Fatalf("genuine replay: err=%v, want CodeWebSignReplay", err)
	}
}

func TestForgedSignatureNeverWritesNonceKey(t *testing.T) {
	kv := &countingKV{KV: memstore.NewKV()}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	v := newOrderVerifier(kv, now)
	for i := 0; i < 20; i++ {
		req := baseReq(now.Unix(), "nonce-flood-"+string(rune('a'+i))+"-padpad", "bad")
		if err := v.Verify(context.Background(), req); authkit.CodeOf(err) != authkit.CodeWebSignInvalid {
			t.Fatalf("req %d: err=%v", i, err)
		}
	}
	if n := kv.setNX.Load(); n != 0 {
		t.Fatalf("unauthenticated flood wrote %d nonce keys, want 0", n)
	}
}
