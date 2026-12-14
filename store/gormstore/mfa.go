package gormstore

import (
	"context"
	"errors"
	"time"

	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/store/gormstore/internal/model"
	"gorm.io/gorm"
)

// MFAStore persists TOTP enrolments (auth_mfa_totp) and recovery-code hashes
// (auth_recovery_code). It implements mfa.TotpStore and mfa.RecoveryStore.
type MFAStore struct {
	db *gorm.DB
}

var (
	_ mfa.TotpStore     = (*MFAStore)(nil)
	_ mfa.RecoveryStore = (*MFAStore)(nil)
)

// NewMFAStore constructs MFAStore.
func NewMFAStore(db *gorm.DB) *MFAStore { return &MFAStore{db: db} }

// GetBySubject implements mfa.TotpStore.
func (s *MFAStore) GetBySubject(ctx context.Context, subjectType string, subjectID int64) (*mfa.TOTP, error) {
	var row model.MFATOTP
	err := DBFromContext(ctx, s.db).WithContext(ctx).Where("subject_type = ? AND subject_id = ?", subjectType, subjectID).First(&row).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return row.ToDomain(), nil
}

// Upsert implements mfa.TotpStore: one row per subject.
func (s *MFAStore) Upsert(ctx context.Context, row *mfa.TOTP) (int64, error) {
	existing, err := s.GetBySubject(ctx, row.SubjectType, row.SubjectID)
	if err != nil {
		return 0, err
	}
	m := model.TOTPFromDomain(row)
	if existing == nil {
		if err := DBFromContext(ctx, s.db).WithContext(ctx).Create(m).Error; err != nil {
			return 0, err
		}
		return m.ID, nil
	}
	err = DBFromContext(ctx, s.db).WithContext(ctx).Model(&model.MFATOTP{}).Where("id = ?", existing.ID).Updates(map[string]interface{}{
		"secret_enc": m.SecretEnc,
		"enabled":    m.Enabled,
	}).Error
	return existing.ID, err
}

// CreateMany implements mfa.RecoveryStore.
func (s *MFAStore) CreateMany(ctx context.Context, rows []*mfa.RecoveryCode) error {
	if len(rows) == 0 {
		return nil
	}
	models := make([]*model.RecoveryCode, len(rows))
	for i, r := range rows {
		models[i] = model.RecoveryFromDomain(r)
	}
	return DBFromContext(ctx, s.db).WithContext(ctx).Create(&models).Error
}

// Consume implements mfa.RecoveryStore: marks one matching unused code used.
func (s *MFAStore) Consume(ctx context.Context, subjectType string, subjectID int64, codeHash string) (bool, error) {
	res := DBFromContext(ctx, s.db).WithContext(ctx).Model(&model.RecoveryCode{}).
		Where("subject_type = ? AND subject_id = ? AND code_hash = ? AND used_at IS NULL", subjectType, subjectID, codeHash).
		Update("used_at", time.Now())
	return res.RowsAffected == 1, res.Error
}

// InvalidateBySubject implements mfa.RecoveryStore: marks every unused code used.
func (s *MFAStore) InvalidateBySubject(ctx context.Context, subjectType string, subjectID int64) error {
	at := time.Now()
	return DBFromContext(ctx, s.db).WithContext(ctx).Model(&model.RecoveryCode{}).
		Where("subject_type = ? AND subject_id = ? AND used_at IS NULL", subjectType, subjectID).
		Update("used_at", at).Error
}
