package redisstore_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/store/redisstore"
	"github.com/redis/go-redis/v9"
)

func newRealKV(t *testing.T) (*redisstore.KV, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	return redisstore.NewKV(redis.NewClient(&redis.Options{Addr: mr.Addr()})), mr
}

// atomicGetDeleter is the single-step read-and-delete port the apps' ticket
// stores type-assert for.
type atomicGetDeleter interface {
	GetDel(ctx context.Context, key string) ([]byte, error)
}

func TestKVSatisfiesAtomicGetDeleter(t *testing.T) {
	kv, _ := newRealKV(t)
	var any interface{} = kv
	if _, ok := any.(atomicGetDeleter); !ok {
		t.Fatal("redisstore.KV does not implement GetDel(ctx, key) ([]byte, error)")
	}
}

func TestKVGetDelAbsentKeyIsNilNil(t *testing.T) {
	kv, _ := newRealKV(t)
	got, err := kv.GetDel(context.Background(), "missing")
	if err != nil || got != nil {
		t.Fatalf("got=%v err=%v, want nil,nil (redis.Nil must not surface)", got, err)
	}
}

func TestKVGetDelReadsThenRemoves(t *testing.T) {
	kv, mr := newRealKV(t)
	ctx := context.Background()
	if err := kv.Set(ctx, "k", []byte("v"), time.Minute); err != nil {
		t.Fatal(err)
	}
	got, err := kv.GetDel(ctx, "k")
	if err != nil || string(got) != "v" {
		t.Fatalf("got=%q err=%v, want v", got, err)
	}
	if mr.Exists("k") {
		t.Fatal("key still present after GetDel")
	}
	if got, err := kv.GetDel(ctx, "k"); err != nil || got != nil {
		t.Fatalf("second GetDel got=%q err=%v, want nil,nil", got, err)
	}
}

func TestKVGetDelConcurrentOneWinner(t *testing.T) {
	kv, _ := newRealKV(t)
	ctx := context.Background()
	if err := kv.Set(ctx, "k", []byte("v"), time.Minute); err != nil {
		t.Fatal(err)
	}
	const n = 20
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		wins  int
		start = make(chan struct{})
	)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			v, err := kv.GetDel(ctx, "k")
			mu.Lock()
			defer mu.Unlock()
			if err == nil && v != nil {
				wins++
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins != 1 {
		t.Fatalf("wins=%d, want 1", wins)
	}
}

func TestKVTicketStoreConsume20ConcurrentOnRealRedis(t *testing.T) {
	kv, _ := newRealKV(t)
	store := &mfa.KVTicketStore{KV: kv}
	ctx := context.Background()
	ticket, err := store.Issue(ctx, "member", 7, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const n = 20
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		wins, gone int
		other      []error
		start      = make(chan struct{})
	)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			p, err := store.Consume(ctx, ticket)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && p != nil:
				wins++
			case errors.Is(err, mfa.ErrTicketGone):
				gone++
			default:
				other = append(other, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins != 1 || gone != n-1 || len(other) != 0 {
		t.Fatalf("wins=%d gone=%d other=%v, want 1/%d/none", wins, gone, other, n-1)
	}
}
