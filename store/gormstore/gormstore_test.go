package gormstore_test

import (
	"context"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/refresh"
	"github.com/andywang2011/go-auth-kit/store/gormstore"
	"github.com/andywang2011/go-auth-kit/store/gormstore/internal/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func openDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(model.All()...); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestRefreshRoundTrip(t *testing.T) {
	db := openDB(t)
	s := gormstore.NewRefreshStore(db)
	ctx := context.Background()
	id, err := s.Create(ctx, &refresh.Token{
		TokenHash: "abc", FamilyID: "fam", SubjectType: "admin", SubjectID: 1,
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil || id == 0 {
		t.Fatal(err)
	}
	row, err := s.GetByHash(ctx, "abc")
	if err != nil || row == nil || row.FamilyID != "fam" {
		t.Fatalf("%+v %v", row, err)
	}
	n, err := s.RevokeIfActive(ctx, id, time.Now(), nil)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	n, err = s.RevokeIfActive(ctx, id, time.Now(), nil)
	if err != nil || n != 0 {
		t.Fatalf("second revoke n=%d err=%v", n, err)
	}
}

func TestMFARoundTrip(t *testing.T) {
	db := openDB(t)
	s := gormstore.NewMFAStore(db)
	ctx := context.Background()

	if got, err := s.GetMFATOTP(ctx, "member", 7); err != nil || got != nil {
		t.Fatalf("missing row: %+v %v", got, err)
	}
	id, err := s.UpsertMFATOTP(ctx, &mfa.TOTP{SubjectType: "member", SubjectID: 7, SecretEnc: "enc1"})
	if err != nil || id == 0 {
		t.Fatal(id, err)
	}
	got, err := s.GetMFATOTP(ctx, "member", 7)
	if err != nil || got == nil || got.SecretEnc != "enc1" || got.Enabled {
		t.Fatalf("%+v %v", got, err)
	}
	id2, err := s.UpsertMFATOTP(ctx, &mfa.TOTP{SubjectType: "member", SubjectID: 7, SecretEnc: "enc2", Enabled: true})
	if err != nil || id2 != id {
		t.Fatalf("upsert must update in place: %d %d %v", id, id2, err)
	}
	if got, _ = s.GetMFATOTP(ctx, "member", 7); got == nil || got.SecretEnc != "enc2" || !got.Enabled {
		t.Fatalf("%+v", got)
	}

	if err := s.CreateRecoveryCodes(ctx, []*mfa.RecoveryCode{
		{SubjectType: "member", SubjectID: 7, CodeHash: "h1"},
		{SubjectType: "member", SubjectID: 7, CodeHash: "h2"},
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ConsumeRecovery(ctx, "member", 7, "h1"); err != nil || !ok {
		t.Fatalf("first consume: %v %v", ok, err)
	}
	if ok, _ := s.ConsumeRecovery(ctx, "member", 7, "h1"); ok {
		t.Fatal("a recovery code was consumed twice")
	}
	if err := s.InvalidateRecoveryCodes(ctx, "member", 7, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.ConsumeRecovery(ctx, "member", 7, "h2"); ok {
		t.Fatal("invalidated code still consumable")
	}
}

func TestEventStoreRecordsLogin(t *testing.T) {
	db := openDB(t)
	s := gormstore.NewEventStore(db)
	err := s.RecordLogin(context.Background(), authkit.LoginEvent{
		SubjectType: "admin", Username: "root", Result: "fail", ReasonCode: "bad_password", IP: "203.0.113.9", RequestID: "r1",
	})
	if err != nil {
		t.Fatal(err)
	}
	var row model.LoginEvent
	if err := db.First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.Username != "root" || row.Result != "fail" || row.ReasonCode != "bad_password" || row.RequestID != "r1" {
		t.Fatalf("%+v", row)
	}
}
