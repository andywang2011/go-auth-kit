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

func newSvc(t *testing.T, check refresh.SubjectChecker) (*refresh.Service, *memstore.Store) {
	t.Helper()
	kv := memstore.NewKV()
	db := memstore.NewStore()
	p := authkit.AdminPolicy().Session
	p.ReuseDetection = true
	sess := session.New(kv, p, nil, nil)
	svc := refresh.New(refresh.NewMemStore(db), sess, p, nil, nil, check)
	return svc, db
}

func TestNormalRotate(t *testing.T) {
	svc, _ := newSvc(t, activeCheck{true})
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
	svc, _ := newSvc(t, activeCheck{true})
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
	svc, _ := newSvc(t, activeCheck{false})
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
	svc, _ := newSvc(t, activeCheck{true})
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
	svc, db := newSvc(t, activeCheck{true})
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
