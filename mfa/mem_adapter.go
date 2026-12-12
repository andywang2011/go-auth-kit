package mfa

import (
	"context"
	"time"

	"github.com/andywang2011/go-auth-kit/store/memstore"
)

type memTotp struct{ s *memstore.Store }

// NewMemTotp adapts memstore to TotpStore.
func NewMemTotp(s *memstore.Store) TotpStore { return memTotp{s} }

func (m memTotp) GetBySubject(ctx context.Context, subjectType string, subjectID int64) (*TOTP, error) {
	row, err := m.s.GetMFATOTP(ctx, subjectType, subjectID)
	return (*TOTP)(row), err
}

func (m memTotp) Upsert(ctx context.Context, row *TOTP) (int64, error) {
	return m.s.UpsertMFATOTP(ctx, (*memstore.TOTPRow)(row))
}

type memRecovery struct{ s *memstore.Store }

// NewMemRecovery adapts memstore to RecoveryStore.
func NewMemRecovery(s *memstore.Store) RecoveryStore { return memRecovery{s} }

func (m memRecovery) CreateMany(ctx context.Context, rows []*RecoveryCode) error {
	mem := make([]*memstore.RecoveryRow, len(rows))
	for i, r := range rows {
		mem[i] = (*memstore.RecoveryRow)(r)
	}
	return m.s.CreateRecoveryCodes(ctx, mem)
}

func (m memRecovery) Consume(ctx context.Context, subjectType string, subjectID int64, codeHash string) (bool, error) {
	return m.s.ConsumeRecovery(ctx, subjectType, subjectID, codeHash)
}

func (m memRecovery) InvalidateBySubject(ctx context.Context, subjectType string, subjectID int64) error {
	return m.s.InvalidateRecoveryCodes(ctx, subjectType, subjectID, time.Now())
}
