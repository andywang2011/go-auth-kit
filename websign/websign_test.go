package websign_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/store/memstore"
	"github.com/andywang2011/go-auth-kit/websign"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

type errKV struct {
	*memstore.KV
}

func (e errKV) SetNX(context.Context, string, []byte, time.Duration) (bool, error) {
	return false, errors.New("redis down")
}

func baseReq(ts int64, nonce, sign string) websign.Request {
	return websign.Request{
		Method:    "POST",
		Path:      "/api/v1/ping",
		RawQuery:  "b=2&a=1",
		Body:      []byte(`{"x":1}`),
		AppKey:    "app1",
		Token:     "tok",
		Sign:      sign,
		Timestamp: strconv.FormatInt(ts, 10),
		Nonce:     nonce,
		SignVer:   "2",
	}
}

func TestV2HappyAndTamper(t *testing.T) {
	kv := memstore.NewKV()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	v := websign.New(websign.Config{
		WindowSeconds: 300,
		Secrets:       map[string][]string{"app1": {"sec"}},
	}, kv, fixedClock{now}, nil)
	req := baseReq(now.Unix(), "nonce-abcdefghijkl", "")
	req.Sign = websign.SignV2("sec", req)
	if err := v.Verify(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	// replay
	if err := v.Verify(context.Background(), req); authkit.CodeOf(err) != authkit.CodeWebSignReplay {
		t.Fatalf("replay: %v", err)
	}
	// tamper body
	req2 := req
	req2.Nonce = "nonce-abcdefghijkm"
	req2.Body = []byte(`{"x":2}`)
	req2.Sign = websign.SignV2("sec", req) // wrong body vs sign
	if err := v.Verify(context.Background(), req2); authkit.CodeOf(err) != authkit.CodeWebSignInvalid {
		t.Fatalf("tamper: %v", err)
	}
}

func TestWindowAndNonce(t *testing.T) {
	kv := memstore.NewKV()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	v := websign.New(websign.Config{WindowSeconds: 60, Secrets: map[string][]string{"app1": {"sec"}}}, kv, fixedClock{now}, nil)
	req := baseReq(now.Unix()-120, "nonce-window000001", "")
	req.Sign = websign.SignV2("sec", req)
	if err := v.Verify(context.Background(), req); authkit.CodeOf(err) != authkit.CodeWebSignInvalid {
		t.Fatalf("window: %v", err)
	}
}

func TestRedisFailClosed(t *testing.T) {
	v := websign.New(websign.Config{Secrets: map[string][]string{"app1": {"sec"}},
		OnRedisError: authkit.WebSignRedisDeny,
	}, errKV{memstore.NewKV()}, fixedClock{time.Now()}, nil)
	req := baseReq(time.Now().Unix(), "nonce-redisfail0001", "")
	req.Sign = websign.SignV2("sec", req)
	if err := v.Verify(context.Background(), req); authkit.CodeOf(err) != authkit.CodeWebSignReplay {
		t.Fatalf("redis fail: %v", err)
	}
}

func TestLegacyV1(t *testing.T) {
	kv := memstore.NewKV()
	body := []byte("hi")
	h := sha256.New()
	h.Write([]byte("app1"))
	h.Write(body)
	h.Write([]byte("tok"))
	h.Write([]byte("sec"))
	sig := hex.EncodeToString(h.Sum(nil))
	req := websign.Request{AppKey: "app1", Token: "tok", Body: body, Sign: sig, SignVer: "1"}

	deny := websign.New(websign.Config{AllowLegacy: false, Secrets: map[string][]string{"app1": {"sec"}}}, kv, nil, nil)
	if err := deny.Verify(context.Background(), req); authkit.CodeOf(err) != authkit.CodeWebSignInvalid {
		t.Fatalf("legacy denied: %v", err)
	}
	allow := websign.New(websign.Config{AllowLegacy: true, Secrets: map[string][]string{"app1": {"sec"}}}, kv, nil, nil)
	if err := allow.Verify(context.Background(), req); err != nil {
		t.Fatal(err)
	}
}

func TestValidateConfig(t *testing.T) {
	if err := websign.ValidateConfig("", websign.Config{}); err == nil {
		t.Fatal("empty env")
	}
	if err := websign.ValidateConfig("production", websign.Config{Disabled: true}); err == nil {
		t.Fatal("prod disable")
	}
	if err := websign.ValidateConfig("development", websign.Config{Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := websign.ValidateConfig("production", websign.Config{OnRedisError: authkit.WebSignRedisAllow}); err == nil {
		t.Fatal("prod must reject OnRedisError=allow")
	}
	if err := websign.ValidateConfig("production", websign.Config{AllowLegacy: true}); err == nil {
		t.Fatal("prod must reject AllowLegacy")
	}
	if err := websign.ValidateConfig("production", websign.Config{}); err != nil {
		t.Fatal(err)
	}
}

func TestSecretRotation(t *testing.T) {
	kv := memstore.NewKV()
	now := time.Now()
	v := websign.New(websign.Config{
		Secrets: map[string][]string{"app1": {"new", "old"}},
	}, kv, fixedClock{now}, nil)
	req := baseReq(now.Unix(), "nonce-rotate0000001", "")
	req.Sign = websign.SignV2("old", req)
	if err := v.Verify(context.Background(), req); err != nil {
		t.Fatal(err)
	}
}

// The zero Config must verify: a forgotten field must not accept everything.
func TestZeroConfigVerifies(t *testing.T) {
	v := websign.New(websign.Config{}, memstore.NewKV(), nil, nil)
	if err := v.Verify(context.Background(), websign.Request{AppKey: "x", SignVer: "2"}); authkit.CodeOf(err) != authkit.CodeWebSignInvalid {
		t.Fatalf("zero config accepted a request: %v", err)
	}
}
