package refresh

import (
	"context"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
)

// Store persists refresh tokens (implemented by memstore / gormstore).
type Store interface {
	Create(ctx context.Context, row *entity.RefreshToken) (int64, error)
	// GetByHash returns the row by token hash including revoked rows.
	GetByHash(ctx context.Context, hash string) (*entity.RefreshToken, error)
	// RevokeIfActive sets revoked_at/replaced_by only when revoked_at IS NULL.
	// Returns rows affected (0 or 1).
	RevokeIfActive(ctx context.Context, id int64, revokedAt time.Time, replacedBy *int64) (int64, error)
	RevokeFamily(ctx context.Context, familyID string, at time.Time) error
	RevokeAllForSubject(ctx context.Context, subjectType string, subjectID int64, at time.Time) error
}
