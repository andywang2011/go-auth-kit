package gormstore

import (
	"context"

	"gorm.io/gorm"
)

type txKey struct{}

// TxRunner runs fn inside one GORM transaction and hands fn a context carrying
// the transaction. The gormstore stores, and any application store that calls
// DBFromContext, then take part in it (for example a refresh rotation together
// with an application write).
type TxRunner struct {
	db *gorm.DB
}

// NewTxRunner constructs a TxRunner.
func NewTxRunner(db *gorm.DB) *TxRunner {
	return &TxRunner{db: db}
}

// InTx runs fn in a transaction; a returned error rolls back, nil commits.
// Nested calls reuse the outer transaction.
func (r *TxRunner) InTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if _, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return fn(ctx)
	}
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(context.WithValue(ctx, txKey{}, tx))
	})
}

// DBFromContext returns the transaction carried by ctx, or fallback when ctx is
// not inside InTx. The result is already bound to ctx.
func DBFromContext(ctx context.Context, fallback *gorm.DB) *gorm.DB {
	if tx, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return tx
	}
	return fallback
}
