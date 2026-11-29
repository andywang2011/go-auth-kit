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
	// memstore always succeeds; policy default is best_effort — covered by Issue success.
	p := authkit.AdminPolicy().Session
	if p.IndexFailureMode != authkit.IndexBestEffort {
		t.Fatal(p.IndexFailureMode)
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
