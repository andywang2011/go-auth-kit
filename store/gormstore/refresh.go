package gormstore

import (
	"context"
	"errors"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
	"gorm.io/gorm"
)

// RefreshStore implements refresh.Store with GORM.
type RefreshStore struct {
	db *gorm.DB
}

// NewRefreshStore constructs a RefreshStore.
func NewRefreshStore(db *gorm.DB) *RefreshStore {
	return &RefreshStore{db: db}
}

// Create inserts a refresh token.
func (s *RefreshStore) Create(ctx context.Context, row *entity.RefreshToken) (int64, error) {
	if err := s.db.WithContext(ctx).Create(row).Error; err != nil {
		return 0, err
	}
	return row.ID, nil
}

// GetByHash returns a row by hash including revoked rows.
func (s *RefreshStore) GetByHash(ctx context.Context, hash string) (*entity.RefreshToken, error) {
	var row entity.RefreshToken
	err := s.db.WithContext(ctx).Where("token_hash = ?", hash).First(&row).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &row, nil
}

// RevokeIfActive conditionally revokes an active token.
func (s *RefreshStore) RevokeIfActive(ctx context.Context, id int64, revokedAt time.Time, replacedBy *int64) (int64, error) {
	res := s.db.WithContext(ctx).Model(&entity.RefreshToken{}).
		Where("id = ? AND revoked_at IS NULL", id).
		Updates(map[string]interface{}{
			"revoked_at":  revokedAt,
			"replaced_by": replacedBy,
		})
	return res.RowsAffected, res.Error
}

// RevokeFamily revokes all tokens in a family (empty family_id falls back to id string match in app logic).
func (s *RefreshStore) RevokeFamily(ctx context.Context, familyID string, at time.Time) error {
	return s.db.WithContext(ctx).Model(&entity.RefreshToken{}).
		Where("family_id = ? AND revoked_at IS NULL", familyID).
		Update("revoked_at", at).Error
}

// RevokeAllForSubject revokes all refresh tokens for a subject.
func (s *RefreshStore) RevokeAllForSubject(ctx context.Context, subjectType string, subjectID int64, at time.Time) error {
	return s.db.WithContext(ctx).Model(&entity.RefreshToken{}).
		Where("subject_type = ? AND subject_id = ? AND revoked_at IS NULL", subjectType, subjectID).
		Update("revoked_at", at).Error
}
