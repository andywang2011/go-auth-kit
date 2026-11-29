package gormstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
	"github.com/andywang2011/go-auth-kit/store/gormstore"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func openDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&entity.RefreshToken{}, &entity.MFATOTP{}, &entity.RecoveryCode{}, &entity.LoginEvent{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestRefreshRoundTrip(t *testing.T) {
	db := openDB(t)
	s := gormstore.NewRefreshStore(db)
	ctx := context.Background()
	id, err := s.Create(ctx, &entity.RefreshToken{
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
