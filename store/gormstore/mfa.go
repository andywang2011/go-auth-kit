package gormstore

import (
	"context"
	"errors"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
	"gorm.io/gorm"
)

// MFAStore persists MFA TOTP and recovery codes.
type MFAStore struct {
	db *gorm.DB
}

// NewMFAStore constructs MFAStore.
func NewMFAStore(db *gorm.DB) *MFAStore { return &MFAStore{db: db} }

// GetMFATOTP loads by subject.
func (s *MFAStore) GetMFATOTP(ctx context.Context, subjectType string, subjectID int64) (*entity.MFATOTP, error) {
	var row entity.MFATOTP
	err := s.db.WithContext(ctx).Where("subject_type = ? AND subject_id = ?", subjectType, subjectID).First(&row).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &row, nil
}

// UpsertMFATOTP creates or updates TOTP row.
func (s *MFAStore) UpsertMFATOTP(ctx context.Context, row *entity.MFATOTP) (int64, error) {
	existing, err := s.GetMFATOTP(ctx, row.SubjectType, row.SubjectID)
	if err != nil {
		return 0, err
	}
	if existing == nil {
		if err := s.db.WithContext(ctx).Create(row).Error; err != nil {
			return 0, err
		}
		return row.ID, nil
	}
	err = s.db.WithContext(ctx).Model(&entity.MFATOTP{}).Where("id = ?", existing.ID).Updates(map[string]interface{}{
		"secret_enc": row.SecretEnc,
		"enabled":    row.Enabled,
	}).Error
	return existing.ID, err
}

// CreateRecoveryCodes inserts recovery code hashes.
func (s *MFAStore) CreateRecoveryCodes(ctx context.Context, rows []*entity.RecoveryCode) error {
	if len(rows) == 0 {
		return nil
	}
	return s.db.WithContext(ctx).Create(&rows).Error
}

// ConsumeRecovery marks a code used.
func (s *MFAStore) ConsumeRecovery(ctx context.Context, subjectType string, subjectID int64, codeHash string) (bool, error) {
	res := s.db.WithContext(ctx).Model(&entity.RecoveryCode{}).
		Where("subject_type = ? AND subject_id = ? AND code_hash = ? AND used_at IS NULL", subjectType, subjectID, codeHash).
		Update("used_at", time.Now())
	return res.RowsAffected == 1, res.Error
}

// InvalidateRecoveryCodes marks all unused codes used.
func (s *MFAStore) InvalidateRecoveryCodes(ctx context.Context, subjectType string, subjectID int64, at time.Time) error {
	return s.db.WithContext(ctx).Model(&entity.RecoveryCode{}).
		Where("subject_type = ? AND subject_id = ? AND used_at IS NULL", subjectType, subjectID).
		Update("used_at", at).Error
}
