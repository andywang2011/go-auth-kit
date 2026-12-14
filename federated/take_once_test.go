package federated_test

import (
	"context"
	"sync"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/federated"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

// gatedKV holds every Get until n callers have read, so a Get-then-Del
// consumer hands the same value to all of them.
type gatedKV struct {
	*memstore.KV
	gate *sync.WaitGroup
}

func (g gatedKV) Get(ctx context.Context, key string) ([]byte, error) {
	b, err := g.KV.Get(ctx, key)
	g.gate.Done()
	g.gate.Wait()
	return b, err
}

// plainKV hides GetDel.
type plainKV struct{ authkit.KV }

func countWinners(n int, take func() bool) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if take() {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return wins
}

func TestStateAndBindTicketTakenOnce(t *testing.T) {
	ctx := context.Background()
	const n = 8
	newKV := func() gatedKV {
		g := &sync.WaitGroup{}
		g.Add(n)
		return gatedKV{KV: memstore.NewKV(), gate: g}
	}

	states := &federated.KVStateStore{KV: newKV()}
	if err := states.Put(ctx, "state-token-000001", federated.StatePayload{Provider: "p"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := countWinners(n, func() bool { v, _ := states.Take(ctx, "state-token-000001"); return v != nil }); got != 1 {
		t.Errorf("state taken %d times, want 1", got)
	}

	binds := &federated.KVBindTicketStore{KV: newKV()}
	if err := binds.Put(ctx, "bind-ticket-000001", federated.BindTicket{Provider: "p"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := countWinners(n, func() bool { v, _ := binds.Take(ctx, "bind-ticket-000001"); return v != nil }); got != 1 {
		t.Errorf("bind ticket taken %d times, want 1", got)
	}
}

func TestTakeRequiresAtomicKV(t *testing.T) {
	ctx := context.Background()
	kv := plainKV{memstore.NewKV()}
	states := &federated.KVStateStore{KV: kv}
	_ = states.Put(ctx, "state-token-000001", federated.StatePayload{}, time.Minute)
	if v, err := states.Take(ctx, "state-token-000001"); err == nil || v != nil {
		t.Errorf("state: got %v, %v; want an error and no payload", v, err)
	}
	binds := &federated.KVBindTicketStore{KV: kv}
	_ = binds.Put(ctx, "bind-ticket-000001", federated.BindTicket{}, time.Minute)
	if v, err := binds.Take(ctx, "bind-ticket-000001"); err == nil || v != nil {
		t.Errorf("bind: got %v, %v; want an error and no ticket", v, err)
	}
}

func TestMalformedValuesNeverBecomeKeys(t *testing.T) {
	ctx := context.Background()
	kv := memstore.NewKV()
	states := &federated.KVStateStore{KV: kv}
	if err := states.Put(ctx, "short", federated.StatePayload{}, time.Minute); err == nil {
		t.Fatal("short state accepted")
	}
	if err := states.Put(ctx, "has space in it 0123", federated.StatePayload{}, time.Minute); err == nil {
		t.Fatal("state with spaces accepted")
	}
	if got, err := states.Take(ctx, "../../etc/passwd-0123456"); got != nil || err != nil {
		t.Fatalf("malformed take: %v %v", got, err)
	}
}
