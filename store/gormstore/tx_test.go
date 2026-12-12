package gormstore_test

import (
	"context"
	"errors"
	"testing"

	"github.com/andywang2011/go-auth-kit/federated"
	"github.com/andywang2011/go-auth-kit/store/gormstore"
	"github.com/andywang2011/go-auth-kit/store/gormstore/internal/model"
)

// T1-1-followup S-104: TxRunner puts account creation and identity linking in one transaction; failure rolls back.
func TestTxRunner_CommitAndRollback(t *testing.T) {
	db := openDB(t)
	tx := gormstore.NewTxRunner(db)
	ctx := context.Background()

	boom := errors.New("boom")
	err := tx.InTx(ctx, func(ctx context.Context) error {
		if err := gormstore.DBFromContext(ctx, db).Create(&model.LoginEvent{}).Error; err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	var n int64
	db.Model(&model.LoginEvent{}).Count(&n)
	if n != 0 {
		t.Fatalf("rollback expected, rows=%d", n)
	}

	if err := tx.InTx(ctx, func(ctx context.Context) error {
		return gormstore.DBFromContext(ctx, db).Create(&model.LoginEvent{}).Error
	}); err != nil {
		t.Fatal(err)
	}
	db.Model(&model.LoginEvent{}).Count(&n)
	if n != 1 {
		t.Fatalf("commit expected, rows=%d", n)
	}
	if gormstore.DBFromContext(ctx, db) != db {
		t.Fatal("outside a transaction the fallback db must be returned")
	}
}

var _ federated.TxRunner = (*gormstore.TxRunner)(nil)
