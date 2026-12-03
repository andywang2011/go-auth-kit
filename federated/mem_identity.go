package federated

import (
	"context"
	"sync"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
)

// MemIdentity is an in-memory IdentityStore for tests.
type MemIdentity struct {
	mu   sync.Mutex
	next int64
	byID map[int64]*entity.Identity
}

// NewMemIdentity constructs MemIdentity.
func NewMemIdentity() *MemIdentity {
	return &MemIdentity{next: 1, byID: make(map[int64]*entity.Identity)}
}

// Create implements IdentityStore.
func (m *MemIdentity) Create(_ context.Context, row *entity.Identity) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.byID {
		if existing.SubjectType == row.SubjectType && existing.Provider == row.Provider && existing.ProviderSub == row.ProviderSub {
			return 0, ErrIdentityExists
		}
	}
	id := m.next
	m.next++
	cp := *row
	cp.ID = id
	now := time.Now()
	cp.CreateTime = now
	cp.UpdateTime = now
	m.byID[id] = &cp
	return id, nil
}

// GetByProviderSub implements IdentityStore.
func (m *MemIdentity) GetByProviderSub(_ context.Context, subjectType, provider, providerSub string) (*entity.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, row := range m.byID {
		if row.SubjectType == subjectType && row.Provider == provider && row.ProviderSub == providerSub {
			cp := *row
			return &cp, nil
		}
	}
	return nil, nil
}

// GetByLinkKey implements IdentityStore.
func (m *MemIdentity) GetByLinkKey(_ context.Context, subjectType, family, linkKey string) (*entity.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, row := range m.byID {
		if row.SubjectType == subjectType && row.ProviderFamily == family && row.LinkKey != nil && *row.LinkKey == linkKey {
			cp := *row
			return &cp, nil
		}
	}
	return nil, nil
}

// ListBySubject implements IdentityStore.
func (m *MemIdentity) ListBySubject(_ context.Context, subjectType string, subjectID int64) ([]*entity.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*entity.Identity
	for _, row := range m.byID {
		if row.SubjectType == subjectType && row.SubjectID == subjectID {
			cp := *row
			out = append(out, &cp)
		}
	}
	return out, nil
}

// Delete implements IdentityStore.
func (m *MemIdentity) Delete(_ context.Context, subjectType string, subjectID, id int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.byID[id]
	if !ok || row.SubjectType != subjectType || row.SubjectID != subjectID {
		return 0, nil
	}
	delete(m.byID, id)
	return 1, nil
}

// CountLoginMethods counts identities for a subject (password counted by caller separately if needed).
func (m *MemIdentity) CountLoginMethods(ctx context.Context, subjectType string, subjectID int64) (int, error) {
	list, err := m.ListBySubject(ctx, subjectType, subjectID)
	return len(list), err
}
