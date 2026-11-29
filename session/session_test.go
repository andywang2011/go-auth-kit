package session_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/session"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

type fixedClock struct{ t time.Time }

func (c *fixedClock) Now() time.Time { return c.t }

type failKV struct {
	*memstore.KV
	zaddErr error
	setErr  error
}

func (kv *failKV) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if kv.setErr != nil {
		return kv.setErr
	}
	return kv.KV.Set(ctx, key, value, ttl)
}

func (kv *failKV) ZAdd(ctx context.Context, key string, score float64, member string) error {
	if kv.zaddErr != nil {
		return kv.zaddErr
	}
	return kv.KV.ZAdd(ctx, key, score, member)
}

func TestSaveUsesHashedKeyAndZSET(t *testing.T) {
	kv := memstore.NewKV()
	p := authkit.MemberPolicy().Session
	svc := session.New(kv, p, nil, nil)
	ctx := context.Background()
	tok, err := svc.Issue(ctx, session.Data{SubjectType: "member", SubjectID: 7})
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Get(ctx, "member", tok)
	if err != nil || got == nil || got.SubjectID != 7 {
		t.Fatalf("get: %+v err=%v", got, err)
	}
	// raw token must not be a Redis key prefix match without hash
	raw, _ := kv.Get(ctx, "pro:web:token:member:"+tok)
	if len(raw) != 0 {
		t.Fatal("must not store under raw token")
	}
	hashes, err := svc.ListTokenHashes(ctx, "member", 7)
	if err != nil || len(hashes) != 1 {
		t.Fatalf("index: %v err=%v", hashes, err)
	}
}

func TestIdleTimeout(t *testing.T) {
	kv := memstore.NewKV()
	clock := &fixedClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	p := authkit.AdminPolicy().Session
	p.IdleTimeout = 30 * time.Minute
	svc := session.New(kv, p, clock, nil)
	ctx := context.Background()
	tok, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 1, LastActive: clock.t})
	if err != nil {
		t.Fatal(err)
	}
	clock.t = clock.t.Add(31 * time.Minute)
	_, err = svc.Get(ctx, "admin", tok)
	if authkit.CodeOf(err) != authkit.CodeTokenExpired {
		t.Fatalf("want idle expire, got %v", err)
	}
}

func TestIndexBestEffort(t *testing.T) {
	p := authkit.MemberPolicy().Session
	if p.IndexFailureMode != authkit.IndexBestEffort {
		t.Fatal(p.IndexFailureMode)
	}
}

func TestAdminPolicyUsesIndexFail(t *testing.T) {
	p := authkit.AdminPolicy().Session
	if p.IndexFailureMode != authkit.IndexFail {
		t.Fatal(p.IndexFailureMode)
	}
}

func TestSaveFailModeDoesNotWriteTokenWhenIndexFails(t *testing.T) {
	ctx := context.Background()
	kv := &failKV{KV: memstore.NewKV(), zaddErr: context.DeadlineExceeded}
	p := authkit.AdminPolicy().Session
	svc := session.New(kv, p, nil, nil)

	err := svc.Save(ctx, "token-1", session.Data{SubjectType: "admin", SubjectID: 9}, time.Hour)
	if err == nil {
		t.Fatal("expected zadd error")
	}
	got, err := svc.Get(ctx, "admin", "token-1")
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("unexpected session: %+v", got)
	}
}

func TestSaveBestEffortWritesTokenWhenIndexFails(t *testing.T) {
	ctx := context.Background()
	kv := &failKV{KV: memstore.NewKV(), zaddErr: context.DeadlineExceeded}
	p := authkit.MemberPolicy().Session
	svc := session.New(kv, p, nil, nil)

	if err := svc.Save(ctx, "token-2", session.Data{SubjectType: "member", SubjectID: 10}, time.Hour); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := svc.Get(ctx, "member", "token-2")
	if err != nil || got == nil || got.SubjectID != 10 {
		t.Fatalf("get: %+v err=%v", got, err)
	}
}

func TestSaveRollsBackIndexWhenTokenWriteFails(t *testing.T) {
	ctx := context.Background()
	kv := &failKV{KV: memstore.NewKV(), setErr: context.DeadlineExceeded}
	p := authkit.AdminPolicy().Session
	svc := session.New(kv, p, nil, nil)

	err := svc.Save(ctx, "token-3", session.Data{SubjectType: "admin", SubjectID: 11}, time.Hour)
	if err == nil {
		t.Fatal("expected set error")
	}
	hashes, err := svc.ListTokenHashes(ctx, "admin", 11)
	if err != nil {
		t.Fatal(err)
	}
	if len(hashes) != 0 {
		t.Fatalf("unexpected hashes: %v", hashes)
	}
}

func TestRefreshCookie(t *testing.T) {
	attrs := session.RefreshCookie("admin_refresh", "tok", "/api/admin/auth", 3600, true)
	if !attrs.HTTPOnly || attrs.Secure != true {
		t.Fatalf("%+v", attrs)
	}
	w := httptest.NewRecorder()
	attrs.Apply(w)
	if c := w.Result().Cookies(); len(c) != 1 || c[0].Name != "admin_refresh" {
		t.Fatalf("%v", c)
	}
}
