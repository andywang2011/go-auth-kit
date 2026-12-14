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
	delErr  error
	zremErr error
}

func (kv *failKV) Del(ctx context.Context, keys ...string) error {
	if kv.delErr != nil {
		return kv.delErr
	}
	return kv.KV.Del(ctx, keys...)
}

func (kv *failKV) ZRem(ctx context.Context, key string, members ...string) error {
	if kv.zremErr != nil {
		return kv.zremErr
	}
	return kv.KV.ZRem(ctx, key, members...)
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
	raw, _ := kv.Get(ctx, "authkit:member:token:member:"+tok)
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

// Peek ignores the idle timeout and never deletes, so logout can still learn the
// subject of an idle-expired access token (S-087).
func TestPeekIgnoresIdleTimeoutAndKeepsKey(t *testing.T) {
	kv := memstore.NewKV()
	clock := &fixedClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	p := authkit.AdminPolicy().Session
	p.IdleTimeout = 30 * time.Minute
	svc := session.New(kv, p, clock, nil)
	ctx := context.Background()
	tok, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 7, LastActive: clock.t})
	if err != nil {
		t.Fatal(err)
	}
	clock.t = clock.t.Add(31 * time.Minute)
	for i := 0; i < 2; i++ {
		got, err := svc.Peek(ctx, "admin", tok)
		if err != nil || got == nil || got.SubjectID != 7 {
			t.Fatalf("peek %d: got %+v, %v", i, got, err)
		}
	}
	if got, err := svc.Peek(ctx, "admin", "missing"); err != nil || got != nil {
		t.Fatalf("missing token: got %+v, %v", got, err)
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
	p.IndexFailureMode = authkit.IndexBestEffort // opt-in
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

// S-086: RevokeAll must not report success when the access-token delete fails.
func TestRevokeAllReturnsDelError(t *testing.T) {
	ctx := context.Background()
	kv := &failKV{KV: memstore.NewKV()}
	svc := session.New(kv, authkit.AdminPolicy().Session, nil, nil)
	tok, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 5})
	if err != nil {
		t.Fatal(err)
	}
	kv.delErr = context.DeadlineExceeded
	if err := svc.RevokeAll(ctx, "admin", 5); err == nil {
		t.Fatal("RevokeAll must return the Del error")
	}
	// the token must still be there (nothing was deleted) so the caller can retry.
	kv.delErr = nil
	if got, _ := svc.Get(ctx, "admin", tok); got == nil {
		t.Fatal("session should survive a failed revoke")
	}
	if err := svc.RevokeAll(ctx, "admin", 5); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got, _ := svc.Get(ctx, "admin", tok); got != nil {
		t.Fatal("session should be gone after successful revoke")
	}
}

// S-086: a failing index removal is also surfaced, and does not stop later tokens being deleted.
func TestRevokeAllContinuesAfterError(t *testing.T) {
	ctx := context.Background()
	kv := &failKV{KV: memstore.NewKV()}
	svc := session.New(kv, authkit.AdminPolicy().Session, nil, nil)
	t1, _ := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 6})
	t2, _ := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 6})
	kv.zremErr = context.DeadlineExceeded
	if err := svc.RevokeAll(ctx, "admin", 6); err == nil {
		t.Fatal("expected ZRem error")
	}
	for _, tok := range []string{t1, t2} {
		if got, _ := svc.Get(ctx, "admin", tok); got != nil {
			t.Fatal("every access token must be deleted even when the index cleanup fails")
		}
	}
}

// S-087: Delete must report a failed delete so Logout cannot claim success.
func TestDeleteReturnsDelError(t *testing.T) {
	ctx := context.Background()
	kv := &failKV{KV: memstore.NewKV()}
	svc := session.New(kv, authkit.AdminPolicy().Session, nil, nil)
	tok, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 12})
	if err != nil {
		t.Fatal(err)
	}
	kv.delErr = context.DeadlineExceeded
	if err := svc.Delete(ctx, "admin", tok); err == nil {
		t.Fatal("Delete must return the Del error")
	}
	hashes, _ := svc.ListTokenHashes(ctx, "admin", 12)
	if len(hashes) != 1 {
		t.Fatalf("index entry must be kept for retry, got %v", hashes)
	}
}

// Touch must not keep a session alive past AbsoluteTimeout.
func TestAbsoluteTimeoutCapsTouch(t *testing.T) {
	kv := memstore.NewKV()
	clock := &fixedClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	kv.SetClock(func() time.Time { return clock.t })
	p := authkit.AdminPolicy().Session
	p.IdleTimeout = 30 * time.Minute
	p.AbsoluteTimeout = 2 * time.Hour
	svc := session.New(kv, p, clock, nil)
	ctx := context.Background()
	tok, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 3})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ { // active every 20 minutes for 2h40m
		clock.t = clock.t.Add(20 * time.Minute)
		got, err := svc.Get(ctx, "admin", tok)
		if clock.t.Sub(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) >= 2*time.Hour {
			if got != nil {
				t.Fatalf("session alive at %v past the absolute cap", clock.t)
			}
			return
		}
		if err != nil || got == nil {
			t.Fatalf("step %d: %v %v", i, got, err)
		}
		if err := svc.Touch(ctx, "admin", tok, got); err != nil {
			t.Fatalf("touch %d: %v", i, err)
		}
	}
	t.Fatal("loop ended without passing the cap")
}
