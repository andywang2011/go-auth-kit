package mfa

import (
	"context"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

type memTotp struct{ s *memstore.Store }

// NewMemTotp adapts memstore to TotpStore.
func NewMemTotp(s *memstore.Store) TotpStore { return memTotp{s} }

func (m memTotp) GetBySubject(ctx context.Context, subjectType string, subjectID int64) (*entity.MFATOTP, error) {
	return m.s.GetMFATOTP(ctx, subjectType, subjectID)
}

func (m memTotp) Upsert(ctx context.Context, row *entity.MFATOTP) (int64, error) {
	return m.s.UpsertMFATOTP(ctx, row)
}

type memRecovery struct{ s *memstore.Store }

// NewMemRecovery adapts memstore to RecoveryStore.
func NewMemRecovery(s *memstore.Store) RecoveryStore { return memRecovery{s} }

func (m memRecovery) CreateMany(ctx context.Context, rows []*entity.RecoveryCode) error {
	return m.s.CreateRecoveryCodes(ctx, rows)
}

func (m memRecovery) Consume(ctx context.Context, subjectType string, subjectID int64, codeHash string) (bool, error) {
	return m.s.ConsumeRecovery(ctx, subjectType, subjectID, codeHash)
}

func (m memRecovery) InvalidateBySubject(ctx context.Context, subjectType string, subjectID int64) error {
	return m.s.InvalidateRecoveryCodes(ctx, subjectType, subjectID, time.Now())
}
