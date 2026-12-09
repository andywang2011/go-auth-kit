package refresh_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/entity"
	"github.com/andywang2011/go-auth-kit/refresh"
	"github.com/andywang2011/go-auth-kit/session"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

type activeCheck struct{ active bool }

func (a activeCheck) IsActive(context.Context, string, int64) (bool, error) {
	return a.active, nil
}

func newSvc(t *testing.T, policy authkit.SessionPolicy, check refresh.SubjectChecker) (*refresh.Service, *memstore.Store, *memstore.KV) {
	t.Helper()
	kv := memstore.NewKV()
	db := memstore.NewStore()
	policy.ReuseDetection = true
	sess := session.New(kv, policy, nil, nil)
	svc := refresh.New(refresh.NewMemStore(db), sess, policy, nil, nil, check)
	return svc, db, kv
}

func TestNormalRotate(t *testing.T) {
	svc, _, _ := newSvc(t, authkit.AdminPolicy().Session, activeCheck{true})
	ctx := context.Background()
	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 1}, true, "d", "ip", "ua")
	if err != nil || pair.RefreshToken == "" {
		t.Fatalf("%+v %v", pair, err)
	}
	next, err := svc.Refresh(ctx, pair.RefreshToken, "d", "ip", "ua", session.Data{})
	if err != nil || next.RefreshToken == "" || next.AccessToken == "" {
		t.Fatalf("%+v %v", next, err)
	}
	_, err = svc.Refresh(ctx, pair.RefreshToken, "d", "ip", "ua", session.Data{})
	if authkit.CodeOf(err) != authkit.CodeRefreshInvalid {
		t.Fatalf("reuse should invalidate: %v", err)
	}
}

func TestReuseRevokesFamily(t *testing.T) {
	svc, _, _ := newSvc(t, authkit.AdminPolicy().Session, activeCheck{true})
	ctx := context.Background()
	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 2}, true, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	next, err := svc.Refresh(ctx, pair.RefreshToken, "", "", "", session.Data{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Refresh(ctx, pair.RefreshToken, "1.2.3.4", "ua", "", session.Data{})
	if authkit.CodeOf(err) != authkit.CodeRefreshInvalid {
		t.Fatal(err)
	}
	_, err = svc.Refresh(ctx, next.RefreshToken, "", "", "", session.Data{})
	if authkit.CodeOf(err) != authkit.CodeRefreshInvalid {
		t.Fatalf("family should be revoked: %v", err)
	}
}

func TestExpired(t *testing.T) {
	kv := memstore.NewKV()
	db := memstore.NewStore()
	p := authkit.MemberPolicy().Session
	sess := session.New(kv, p, nil, nil)
	svc := refresh.New(refresh.NewMemStore(db), sess, p, nil, nil, nil)
	ctx := context.Background()
	raw := "expired-refresh-token-01234567890123456789012345678901"
	_, err := db.CreateRefresh(ctx, &entity.RefreshToken{
		TokenHash:   session.HashToken(raw),
		FamilyID:    "fam1",
		SubjectType: "member",
		SubjectID:   3,
		ExpiresAt:   time.Now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Refresh(ctx, raw, "", "", "", session.Data{})
	if authkit.CodeOf(err) != authkit.CodeRefreshInvalid {
		t.Fatalf("expired: %v", err)
	}
}

func TestDisabledSubject(t *testing.T) {
	svc, _, _ := newSvc(t, authkit.AdminPolicy().Session, activeCheck{false})
	ctx := context.Background()
	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 9}, true, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Refresh(ctx, pair.RefreshToken, "", "", "", session.Data{})
	if authkit.CodeOf(err) != authkit.CodeTokenExpired {
		t.Fatalf("want token expired, got %v", err)
	}
}

func TestConcurrentRefreshOneWins(t *testing.T) {
	svc, _, _ := newSvc(t, authkit.AdminPolicy().Session, activeCheck{true})
	ctx := context.Background()
	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 4}, true, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.Refresh(ctx, pair.RefreshToken, "", "", "", session.Data{}); err == nil {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 1 {
		t.Fatalf("want exactly 1 success, got %d", okCount.Load())
	}
}

func TestLogoutRevokesRefresh(t *testing.T) {
	svc, db, _ := newSvc(t, authkit.AdminPolicy().Session, activeCheck{true})
	ctx := context.Background()
	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 5}, true, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Logout(ctx, "admin", pair.AccessToken, 5); err != nil {
		t.Fatal(err)
	}
	row, _ := db.GetRefreshByHash(ctx, session.HashToken(pair.RefreshToken))
	if row == nil || row.RevokedAt == nil {
		t.Fatal("refresh should be revoked on logout")
	}
}

func TestMemberLogoutRevokesOnlyCurrentFamily(t *testing.T) {
	p := authkit.MemberPolicy().Session
	svc, db, _ := newSvc(t, p, activeCheck{true})
	ctx := context.Background()

	first, err := svc.Issue(ctx, session.Data{SubjectType: "member", SubjectID: 15}, true, "device-1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.Issue(ctx, session.Data{SubjectType: "member", SubjectID: 15}, true, "device-2", "", "")
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.Logout(ctx, "member", first.AccessToken, 15); err != nil {
		t.Fatal(err)
	}
	firstRow, _ := db.GetRefreshByHash(ctx, session.HashToken(first.RefreshToken))
	secondRow, _ := db.GetRefreshByHash(ctx, session.HashToken(second.RefreshToken))
	if firstRow == nil || firstRow.RevokedAt == nil {
		t.Fatal("current family should be revoked")
	}
	if secondRow == nil || secondRow.RevokedAt != nil {
		t.Fatal("other device should remain active")
	}
	if _, err := svc.Refresh(ctx, second.RefreshToken, "device-2", "", "", session.Data{}); err != nil {
		t.Fatalf("other device should still refresh: %v", err)
	}
}

func TestLogoutAllRevokesEveryFamily(t *testing.T) {
	p := authkit.MemberPolicy().Session
	svc, db, _ := newSvc(t, p, activeCheck{true})
	ctx := context.Background()

	first, err := svc.Issue(ctx, session.Data{SubjectType: "member", SubjectID: 16}, true, "device-1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.Issue(ctx, session.Data{SubjectType: "member", SubjectID: 16}, true, "device-2", "", "")
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.LogoutAll(ctx, "member", 16); err != nil {
		t.Fatal(err)
	}
	firstRow, _ := db.GetRefreshByHash(ctx, session.HashToken(first.RefreshToken))
	secondRow, _ := db.GetRefreshByHash(ctx, session.HashToken(second.RefreshToken))
	if firstRow == nil || firstRow.RevokedAt == nil || secondRow == nil || secondRow.RevokedAt == nil {
		t.Fatal("all refresh tokens should be revoked")
	}
}

type delFailKV struct {
	*memstore.KV
	err error
}

func (k *delFailKV) Del(ctx context.Context, keys ...string) error {
	if k.err != nil {
		return k.err
	}
	return k.KV.Del(ctx, keys...)
}

// S-086: a failed access revoke is reported, and does not skip the refresh revoke.
func TestRevokeAllAccessFailureStillRevokesRefresh(t *testing.T) {
	policy := authkit.AdminPolicy().Session
	policy.ReuseDetection = true
	kv := &delFailKV{KV: memstore.NewKV()}
	db := memstore.NewStore()
	sess := session.New(kv, policy, nil, nil)
	svc := refresh.New(refresh.NewMemStore(db), sess, policy, nil, nil, nil)
	ctx := context.Background()
	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 3}, true, "d", "ip", "ua")
	if err != nil {
		t.Fatal(err)
	}
	kv.err = context.DeadlineExceeded
	if err := svc.RevokeAll(ctx, "admin", 3); err == nil {
		t.Fatal("RevokeAll must report the access revoke failure")
	}
	if _, err := svc.Refresh(ctx, pair.RefreshToken, "d", "ip", "ua", session.Data{}); authkit.CodeOf(err) != authkit.CodeRefreshInvalid {
		t.Fatalf("refresh must be revoked even when access revoke failed, got %v", err)
	}
}

type getFailKV struct {
	*memstore.KV
	err error
}

func (k *getFailKV) Get(ctx context.Context, key string) ([]byte, error) {
	if k.err != nil {
		return nil, k.err
	}
	return k.KV.Get(ctx, key)
}

type testClock struct{ t time.Time }

func (c *testClock) Now() time.Time { return c.t }

// S-087: the access session is gone (idle timeout deleted it); logout must still
// revoke every refresh token of the subject, found through the refresh token.
func TestLogoutSessionRevokesRefreshWhenAccessExpiredByIdle(t *testing.T) {
	policy := authkit.AdminPolicy().Session
	policy.IdleTimeout = 10 * time.Minute
	policy.ReuseDetection = true
	clock := &testClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	kv := memstore.NewKV()
	db := memstore.NewStore()
	sess := session.New(kv, policy, clock, nil)
	svc := refresh.New(refresh.NewMemStore(db), sess, policy, clock, nil, nil)
	ctx := context.Background()

	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 4, LastActive: clock.t}, true, "d", "ip", "ua")
	if err != nil {
		t.Fatal(err)
	}
	other, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 4, LastActive: clock.t}, true, "d2", "ip", "ua")
	if err != nil {
		t.Fatal(err)
	}
	clock.t = clock.t.Add(11 * time.Minute) // idle timeout: Get deletes access and reports expiry.

	if err := svc.LogoutSession(ctx, "admin", pair.AccessToken, pair.RefreshToken); err != nil {
		t.Fatalf("LogoutSession: %v", err)
	}
	for name, raw := range map[string]string{"current": pair.RefreshToken, "other device": other.RefreshToken} {
		if _, err := svc.Refresh(ctx, raw, "d", "ip", "ua", session.Data{}); authkit.CodeOf(err) != authkit.CodeRefreshInvalid {
			t.Fatalf("%s refresh must be revoked, got %v", name, err)
		}
	}
}

// S-087 (T1-2): the access session expired by idle timeout and the client sends
// only the access token (no refresh cookie reached the API). The subject must be
// remembered before the idle check deletes the access key, so the subject's
// refresh tokens are still revoked.
func TestLogoutSessionAccessOnlyAfterIdleTimeoutRevokesRefresh(t *testing.T) {
	policy := authkit.AdminPolicy().Session
	policy.IdleTimeout = 10 * time.Minute
	clock := &testClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	kv := memstore.NewKV()
	db := memstore.NewStore()
	sess := session.New(kv, policy, clock, nil)
	svc := refresh.New(refresh.NewMemStore(db), sess, policy, clock, nil, nil)
	ctx := context.Background()

	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 5, LastActive: clock.t}, true, "d", "ip", "ua")
	if err != nil {
		t.Fatal(err)
	}
	clock.t = clock.t.Add(11 * time.Minute)

	if err := svc.LogoutSession(ctx, "admin", pair.AccessToken, ""); err != nil {
		t.Fatalf("LogoutSession: %v", err)
	}
	if _, err := svc.Refresh(ctx, pair.RefreshToken, "d", "ip", "ua", session.Data{}); authkit.CodeOf(err) != authkit.CodeRefreshInvalid {
		t.Fatalf("refresh must be revoked after access-only logout of an idle-expired session, got %v", err)
	}
}

// S-087 (T1-2): the older Logout(subjectID=0) has the same idle-timeout path.
func TestLogoutAccessOnlyAfterIdleTimeoutRevokesRefresh(t *testing.T) {
	policy := authkit.AdminPolicy().Session
	policy.IdleTimeout = 10 * time.Minute
	policy.LogoutScope = authkit.LogoutAll
	clock := &testClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	sess := session.New(memstore.NewKV(), policy, clock, nil)
	svc := refresh.New(refresh.NewMemStore(memstore.NewStore()), sess, policy, clock, nil, nil)
	ctx := context.Background()

	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 6, LastActive: clock.t}, true, "d", "ip", "ua")
	if err != nil {
		t.Fatal(err)
	}
	clock.t = clock.t.Add(11 * time.Minute)
	if err := svc.Logout(ctx, "admin", pair.AccessToken, 0); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := svc.Refresh(ctx, pair.RefreshToken, "d", "ip", "ua", session.Data{}); authkit.CodeOf(err) != authkit.CodeRefreshInvalid {
		t.Fatalf("refresh must be revoked, got %v", err)
	}
}

// S-087: no access token at all, only the refresh token.
func TestLogoutSessionWithRefreshOnly(t *testing.T) {
	svc, _, _ := newSvc(t, authkit.AdminPolicy().Session, nil)
	ctx := context.Background()
	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 8}, true, "d", "ip", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.LogoutSession(ctx, "admin", "", pair.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Refresh(ctx, pair.RefreshToken, "d", "ip", "ua", session.Data{}); authkit.CodeOf(err) != authkit.CodeRefreshInvalid {
		t.Fatalf("refresh must be revoked, got %v", err)
	}
}

// S-087: a refresh token of another subject type must not be honoured.
func TestLogoutSessionIgnoresRefreshOfOtherSubjectType(t *testing.T) {
	svc, _, _ := newSvc(t, authkit.AdminPolicy().Session, nil)
	ctx := context.Background()
	pair, err := svc.Issue(ctx, session.Data{SubjectType: "member", SubjectID: 8}, true, "d", "ip", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.LogoutSession(ctx, "admin", "", pair.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Refresh(ctx, pair.RefreshToken, "d", "ip", "ua", session.Data{}); err != nil {
		t.Fatalf("member refresh must be untouched by an admin logout: %v", err)
	}
}

// S-087: an infrastructure failure while loading the access session must not be reported as success.
func TestLogoutDoesNotReportSuccessWhenAccessLookupFails(t *testing.T) {
	policy := authkit.AdminPolicy().Session
	kv := &getFailKV{KV: memstore.NewKV()}
	sess := session.New(kv, policy, nil, nil)
	svc := refresh.New(refresh.NewMemStore(memstore.NewStore()), sess, policy, nil, nil, nil)
	ctx := context.Background()
	pair, err := svc.Issue(ctx, session.Data{SubjectType: "admin", SubjectID: 2}, true, "d", "ip", "ua")
	if err != nil {
		t.Fatal(err)
	}
	kv.err = context.DeadlineExceeded
	if err := svc.Logout(ctx, "admin", pair.AccessToken, 0); err == nil {
		t.Fatal("Logout must fail when the subject cannot be determined because of a backend error")
	}
	if err := svc.LogoutSession(ctx, "admin", pair.AccessToken, ""); err == nil {
		t.Fatal("LogoutSession must fail when the subject cannot be determined because of a backend error")
	}
}
