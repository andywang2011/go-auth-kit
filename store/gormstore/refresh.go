package gormstore

import (
	"context"
	"errors"
	"time"

	"github.com/andywang2011/go-auth-kit/refresh"
	"github.com/andywang2011/go-auth-kit/store/gormstore/internal/model"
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
func (s *RefreshStore) Create(ctx context.Context, row *refresh.Token) (int64, error) {
	m := model.RefreshFromDomain(row)
	if err := DBFromContext(ctx, s.db).WithContext(ctx).Create(m).Error; err != nil {
		return 0, err
	}
	return m.ID, nil
}

// GetByHash returns a row by hash including revoked rows.
func (s *RefreshStore) GetByHash(ctx context.Context, hash string) (*refresh.Token, error) {
	var row model.RefreshToken
	err := DBFromContext(ctx, s.db).WithContext(ctx).Where("token_hash = ?", hash).First(&row).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return row.ToDomain(), nil
}

// RevokeIfActive conditionally revokes an active token.
func (s *RefreshStore) RevokeIfActive(ctx context.Context, id int64, revokedAt time.Time, replacedBy *int64) (int64, error) {
	res := DBFromContext(ctx, s.db).WithContext(ctx).Model(&model.RefreshToken{}).
		Where("id = ? AND revoked_at IS NULL", id).
		Updates(map[string]interface{}{
			"revoked_at":  revokedAt,
			"replaced_by": replacedBy,
		})
	return res.RowsAffected, res.Error
}

// RevokeFamily revokes all tokens in a family (empty family_id falls back to id string match in app logic).
func (s *RefreshStore) RevokeFamily(ctx context.Context, familyID string, at time.Time) error {
	return DBFromContext(ctx, s.db).WithContext(ctx).Model(&model.RefreshToken{}).
		Where("family_id = ? AND revoked_at IS NULL", familyID).
		Update("revoked_at", at).Error
}

// RevokeAllForSubject revokes all refresh tokens for a subject.
func (s *RefreshStore) RevokeAllForSubject(ctx context.Context, subjectType string, subjectID int64, at time.Time) error {
	return DBFromContext(ctx, s.db).WithContext(ctx).Model(&model.RefreshToken{}).
		Where("subject_type = ? AND subject_id = ? AND revoked_at IS NULL", subjectType, subjectID).
		Update("revoked_at", at).Error
}

// DeleteExpired removes refresh tokens that expired before cutoff, revoked or
// not, in batches of at most limit rows (default 1000). It returns the number
// removed; call it from a scheduled job so token metadata (IP, user agent) is
// not kept forever.
func (s *RefreshStore) DeleteExpired(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	ids := DBFromContext(ctx, s.db).WithContext(ctx).Model(&model.RefreshToken{}).
		Select("id").Where("expires_at < ?", cutoff).Limit(limit)
	res := DBFromContext(ctx, s.db).WithContext(ctx).
		Where("id IN (?)", DBFromContext(ctx, s.db).Table("(?) AS t", ids).Select("id")).
		Delete(&model.RefreshToken{})
	return res.RowsAffected, res.Error
}
