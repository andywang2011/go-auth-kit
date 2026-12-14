package gormstore

import (
	"context"
	"errors"
	"time"

	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/store/gormstore/internal/model"
	"gorm.io/gorm"
)

// MFAStore persists MFA TOTP and recovery codes.
type MFAStore struct {
	db *gorm.DB
}

// NewMFAStore constructs MFAStore.
func NewMFAStore(db *gorm.DB) *MFAStore { return &MFAStore{db: db} }

// GetMFATOTP loads by subject.
func (s *MFAStore) GetMFATOTP(ctx context.Context, subjectType string, subjectID int64) (*mfa.TOTP, error) {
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

// UpsertMFATOTP creates or updates TOTP row.
func (s *MFAStore) UpsertMFATOTP(ctx context.Context, row *mfa.TOTP) (int64, error) {
	existing, err := s.GetMFATOTP(ctx, row.SubjectType, row.SubjectID)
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

// CreateRecoveryCodes inserts recovery code hashes.
func (s *MFAStore) CreateRecoveryCodes(ctx context.Context, rows []*mfa.RecoveryCode) error {
	if len(rows) == 0 {
		return nil
	}
	models := make([]*model.RecoveryCode, len(rows))
	for i, r := range rows {
		models[i] = model.RecoveryFromDomain(r)
	}
	return DBFromContext(ctx, s.db).WithContext(ctx).Create(&models).Error
}

// ConsumeRecovery marks a code used.
func (s *MFAStore) ConsumeRecovery(ctx context.Context, subjectType string, subjectID int64, codeHash string) (bool, error) {
	res := DBFromContext(ctx, s.db).WithContext(ctx).Model(&model.RecoveryCode{}).
		Where("subject_type = ? AND subject_id = ? AND code_hash = ? AND used_at IS NULL", subjectType, subjectID, codeHash).
		Update("used_at", time.Now())
	return res.RowsAffected == 1, res.Error
}

// InvalidateRecoveryCodes marks all unused codes used.
func (s *MFAStore) InvalidateRecoveryCodes(ctx context.Context, subjectType string, subjectID int64, at time.Time) error {
	return DBFromContext(ctx, s.db).WithContext(ctx).Model(&model.RecoveryCode{}).
		Where("subject_type = ? AND subject_id = ? AND used_at IS NULL", subjectType, subjectID).
		Update("used_at", at).Error
}
