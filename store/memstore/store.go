package memstore

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/refresh"
)

// ErrDuplicate is returned by RefreshStore.Create for a token hash that is
// already stored, as a unique index would.
var ErrDuplicate = errors.New("memstore: duplicate key")

// Store is an in-memory table store for refresh tokens, TOTP enrolments and
// recovery codes, for unit tests and single-process use. Use the views it
// hands out: Refresh implements refresh.Store, MFA implements mfa.TotpStore
// and mfa.RecoveryStore. Both views share the store's tables.
type Store struct {
	mu            sync.Mutex
	nextID        int64
	refresh       map[int64]*refresh.Token
	refreshByHash map[string]int64
	totp          map[int64]*mfa.TOTP
	totpBySubject map[string]int64
	recovery      map[int64]*mfa.RecoveryCode
}

// NewStore returns an empty memory store.
func NewStore() *Store {
	return &Store{
		nextID:        1,
		refresh:       make(map[int64]*refresh.Token),
		refreshByHash: make(map[string]int64),
		totp:          make(map[int64]*mfa.TOTP),
		totpBySubject: make(map[string]int64),
		recovery:      make(map[int64]*mfa.RecoveryCode),
	}
}

// Refresh returns the refresh.Store view of s.
func (s *Store) Refresh() *RefreshStore { return &RefreshStore{s: s} }

// MFA returns the mfa.TotpStore / mfa.RecoveryStore view of s.
func (s *Store) MFA() *MFAStore { return &MFAStore{s: s} }

func (s *Store) alloc() int64 {
	id := s.nextID
	s.nextID++
	return id
}

func subjectKey(st string, id int64) string {
	return st + ":" + strconv.FormatInt(id, 10)
}

// RefreshStore implements refresh.Store over a Store.
type RefreshStore struct{ s *Store }

var _ refresh.Store = (*RefreshStore)(nil)

// Create implements refresh.Store.
func (r *RefreshStore) Create(_ context.Context, row *refresh.Token) (int64, error) {
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.refreshByHash[row.TokenHash]; dup {
		return 0, ErrDuplicate // token_hash is unique in every real store
	}
	id := s.alloc()
	cp := *row
	cp.ID = id
	if cp.CreateTime.IsZero() {
		cp.CreateTime = time.Now()
	}
	s.refresh[id] = &cp
	s.refreshByHash[cp.TokenHash] = id
	return id, nil
}

// GetByHash implements refresh.Store; revoked rows are returned too.
func (r *RefreshStore) GetByHash(_ context.Context, hash string) (*refresh.Token, error) {
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.refreshByHash[hash]
	if !ok {
		return nil, nil
	}
	cp := *s.refresh[id]
	return &cp, nil
}

// RevokeIfActive implements refresh.Store.
func (r *RefreshStore) RevokeIfActive(_ context.Context, id int64, revokedAt time.Time, replacedBy *int64) (int64, error) {
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.refresh[id]
	if !ok || row.RevokedAt != nil {
		return 0, nil
	}
	t := revokedAt
	row.RevokedAt = &t
	row.ReplacedBy = replacedBy
	return 1, nil
}

// RevokeFamily implements refresh.Store. A row without a family id belongs to
// the family named by its own id (rows written before family ids existed).
func (r *RefreshStore) RevokeFamily(_ context.Context, familyID string, at time.Time) error {
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, row := range s.refresh {
		fid := row.FamilyID
		if fid == "" {
			fid = strconv.FormatInt(row.ID, 10)
		}
		if fid != familyID || row.RevokedAt != nil {
			continue
		}
		t := at
		row.RevokedAt = &t
	}
	return nil
}

// RevokeAllForSubject implements refresh.Store.
func (r *RefreshStore) RevokeAllForSubject(_ context.Context, subjectType string, subjectID int64, at time.Time) error {
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, row := range s.refresh {
		if row.SubjectType != subjectType || row.SubjectID != subjectID || row.RevokedAt != nil {
			continue
		}
		t := at
		row.RevokedAt = &t
	}
	return nil
}

// MFAStore implements mfa.TotpStore and mfa.RecoveryStore over a Store.
type MFAStore struct{ s *Store }

var (
	_ mfa.TotpStore     = (*MFAStore)(nil)
	_ mfa.RecoveryStore = (*MFAStore)(nil)
)

// GetBySubject implements mfa.TotpStore.
func (m *MFAStore) GetBySubject(_ context.Context, subjectType string, subjectID int64) (*mfa.TOTP, error) {
	s := m.s
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.totpBySubject[subjectKey(subjectType, subjectID)]
	if !ok {
		return nil, nil
	}
	cp := *s.totp[id]
	return &cp, nil
}

// Upsert implements mfa.TotpStore: one row per subject.
func (m *MFAStore) Upsert(_ context.Context, row *mfa.TOTP) (int64, error) {
	s := m.s
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	key := subjectKey(row.SubjectType, row.SubjectID)
	if id, ok := s.totpBySubject[key]; ok {
		cur := s.totp[id]
		cur.SecretEnc = row.SecretEnc
		cur.Enabled = row.Enabled
		cur.UpdateTime = now
		return id, nil
	}
	id := s.alloc()
	cp := *row
	cp.ID = id
	cp.CreateTime = now
	cp.UpdateTime = now
	s.totp[id] = &cp
	s.totpBySubject[key] = id
	return id, nil
}

// CreateMany implements mfa.RecoveryStore.
func (m *MFAStore) CreateMany(_ context.Context, rows []*mfa.RecoveryCode) error {
	s := m.s
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, row := range rows {
		cp := *row
		cp.ID = s.alloc()
		cp.CreateTime = now
		s.recovery[cp.ID] = &cp
	}
	return nil
}

// Consume implements mfa.RecoveryStore: marks one matching unused code used.
func (m *MFAStore) Consume(_ context.Context, subjectType string, subjectID int64, codeHash string) (bool, error) {
	s := m.s
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, row := range s.recovery {
		if row.SubjectType == subjectType && row.SubjectID == subjectID && row.CodeHash == codeHash && row.UsedAt == nil {
			row.UsedAt = &now
			return true, nil
		}
	}
	return false, nil
}

// InvalidateBySubject implements mfa.RecoveryStore: marks every unused code used.
func (m *MFAStore) InvalidateBySubject(_ context.Context, subjectType string, subjectID int64) error {
	s := m.s
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, row := range s.recovery {
		if row.SubjectType == subjectType && row.SubjectID == subjectID && row.UsedAt == nil {
			t := now
			row.UsedAt = &t
		}
	}
	return nil
}
