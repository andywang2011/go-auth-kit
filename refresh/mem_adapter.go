package refresh

import (
	"context"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

type memStoreAdapter struct{ s *memstore.Store }

// NewMemStore adapts memstore.Store to refresh.Store.
func NewMemStore(s *memstore.Store) Store {
	return memStoreAdapter{s}
}

func (a memStoreAdapter) Create(ctx context.Context, row *entity.RefreshToken) (int64, error) {
	return a.s.CreateRefresh(ctx, row)
}

func (a memStoreAdapter) GetByHash(ctx context.Context, hash string) (*entity.RefreshToken, error) {
	return a.s.GetRefreshByHash(ctx, hash)
}

func (a memStoreAdapter) RevokeIfActive(ctx context.Context, id int64, revokedAt time.Time, replacedBy *int64) (int64, error) {
	return a.s.UpdateRefreshConditionally(ctx, id, revokedAt, replacedBy)
}

func (a memStoreAdapter) RevokeFamily(ctx context.Context, familyID string, at time.Time) error {
	return a.s.RevokeRefreshFamily(ctx, familyID, at)
}

func (a memStoreAdapter) RevokeAllForSubject(ctx context.Context, subjectType string, subjectID int64, at time.Time) error {
	return a.s.RevokeAllRefreshForSubject(ctx, subjectType, subjectID, at)
}
