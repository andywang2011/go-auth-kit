package memstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/andywang2011/go-auth-kit/store/memstore"
)

func TestKV_IncrWithTTLSetsExpiry(t *testing.T) {
	kv := memstore.NewKV()
	ctx := context.Background()
	n, err := kv.IncrWithTTL(ctx, "fail:a", time.Minute)
	if err != nil || n != 1 {
		t.Fatalf("incr1: n=%d err=%v", n, err)
	}
	if !kv.HasTTL("fail:a") {
		t.Fatal("expected TTL on first incr")
	}
	n, err = kv.IncrWithTTL(ctx, "fail:a", time.Minute)
	if err != nil || n != 2 {
		t.Fatalf("incr2: n=%d err=%v", n, err)
	}
}

func TestKV_SetNX(t *testing.T) {
	kv := memstore.NewKV()
	ctx := context.Background()
	ok, err := kv.SetNX(ctx, "nonce", []byte("1"), time.Minute)
	if err != nil || !ok {
		t.Fatalf("first setnx: ok=%v err=%v", ok, err)
	}
	ok, err = kv.SetNX(ctx, "nonce", []byte("1"), time.Minute)
	if err != nil || ok {
		t.Fatalf("second setnx should fail: ok=%v err=%v", ok, err)
	}
}

func TestKV_ZSet(t *testing.T) {
	kv := memstore.NewKV()
	ctx := context.Background()
	_ = kv.ZAdd(ctx, "sessions:1", 100, "tok1")
	_ = kv.ZAdd(ctx, "sessions:1", 200, "tok2")
	_ = kv.ZRemRangeByScore(ctx, "sessions:1", 0, 150)
	got, err := kv.ZRangeByScore(ctx, "sessions:1", 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "tok2" {
		t.Fatalf("got=%v", got)
	}
}
