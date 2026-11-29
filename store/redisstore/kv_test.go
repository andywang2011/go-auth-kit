package redisstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/andywang2011/go-auth-kit/store/redisstore"
	"github.com/redis/go-redis/v9"
)

func TestKVIncrAndZSet(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	kv := redisstore.NewKV(rdb)
	ctx := context.Background()
	n, err := kv.IncrWithTTL(ctx, "fail:a", time.Minute)
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if mr.TTL("fail:a") <= 0 {
		t.Fatal("expected TTL")
	}
	n, err = kv.IncrWithTTL(ctx, "fail:a", time.Minute)
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	ok, err := kv.SetNX(ctx, "nonce", []byte("1"), time.Minute)
	if err != nil || !ok {
		t.Fatal(err)
	}
	ok, err = kv.SetNX(ctx, "nonce", []byte("1"), time.Minute)
	if err != nil || ok {
		t.Fatal("setnx should fail")
	}
	_ = kv.ZAdd(ctx, "z", 1, "a")
	_ = kv.ZAdd(ctx, "z", 2, "b")
	_ = kv.ZRemRangeByScore(ctx, "z", 0, 1)
	got, err := kv.ZRangeByScore(ctx, "z", 0, 10)
	if err != nil || len(got) != 1 || got[0] != "b" {
		t.Fatalf("%v %v", got, err)
	}
}
