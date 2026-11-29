package memstore

import (
	"context"
	"sync"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
)

// Store is an in-memory relational store for auth tables (L4 skeleton + L9 contracts).
type Store struct {
	mu            sync.Mutex
	nextID        int64
	refresh       map[int64]*entity.RefreshToken
	refreshByHash map[string]int64
	identities    map[int64]*entity.Identity
	mfa           map[int64]*entity.MFATOTP
	mfaBySubject  map[string]int64
	recovery      map[int64]*entity.RecoveryCode
	events        []*entity.LoginEvent
	verifications map[int64]*entity.Verification
}

// NewStore returns an empty memory store.
func NewStore() *Store {
	return &Store{
		nextID:        1,
		refresh:       make(map[int64]*entity.RefreshToken),
		refreshByHash: make(map[string]int64),
		identities:    make(map[int64]*entity.Identity),
		mfa:           make(map[int64]*entity.MFATOTP),
		mfaBySubject:  make(map[string]int64),
		recovery:      make(map[int64]*entity.RecoveryCode),
		verifications: make(map[int64]*entity.Verification),
	}
}

func (s *Store) alloc() int64 {
	id := s.nextID
	s.nextID++
	return id
}

func subjectKey(st string, id int64) string {
	return st + ":" + itoa(id)
}

func itoa(id int64) string {
	const digits = "0123456789"
	if id == 0 {
		return "0"
	}
	neg := id < 0
	if neg {
		id = -id
	}
	var b [20]byte
	i := len(b)
	for id > 0 {
		i--
		b[i] = digits[id%10]
		id /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// CreateRefresh inserts a refresh token row.
func (s *Store) CreateRefresh(_ context.Context, row *entity.RefreshToken) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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

// GetRefreshByHash returns a refresh row by hash including revoked rows.
func (s *Store) GetRefreshByHash(_ context.Context, hash string) (*entity.RefreshToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.refreshByHash[hash]
	if !ok {
		return nil, nil
	}
	cp := *s.refresh[id]
	return &cp, nil
}

// UpdateRefreshConditionally revokes a row when revoked_at IS NULL.
// Returns rows affected (0 or 1).
func (s *Store) UpdateRefreshConditionally(_ context.Context, id int64, revokedAt time.Time, replacedBy *int64) (int64, error) {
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

// RevokeRefreshFamily marks all tokens in a family revoked.
func (s *Store) RevokeRefreshFamily(_ context.Context, familyID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, row := range s.refresh {
		fid := row.FamilyID
		if fid == "" {
			fid = itoa(row.ID)
		}
		if fid != familyID || row.RevokedAt != nil {
			continue
		}
		t := at
		row.RevokedAt = &t
	}
	return nil
}

// RevokeAllRefreshForSubject revokes all refresh tokens for a subject.
func (s *Store) RevokeAllRefreshForSubject(_ context.Context, subjectType string, subjectID int64, at time.Time) error {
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

// CreateIdentity inserts an identity.
func (s *Store) CreateIdentity(_ context.Context, row *entity.Identity) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.alloc()
	cp := *row
	cp.ID = id
	now := time.Now()
	if cp.CreateTime.IsZero() {
		cp.CreateTime = now
	}
	cp.UpdateTime = now
	s.identities[id] = &cp
	return id, nil
}

// ListIdentities lists identities for a subject.
func (s *Store) ListIdentities(_ context.Context, subjectType string, subjectID int64) ([]*entity.Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*entity.Identity
	for _, row := range s.identities {
		if row.SubjectType == subjectType && row.SubjectID == subjectID {
			cp := *row
			out = append(out, &cp)
		}
	}
	return out, nil
}

// DeleteIdentity deletes by id.
func (s *Store) DeleteIdentity(_ context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.identities, id)
	return nil
}

// UpsertMFATOTP creates or updates MFA TOTP for a subject.
func (s *Store) UpsertMFATOTP(_ context.Context, row *entity.MFATOTP) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := subjectKey(row.SubjectType, row.SubjectID)
	if id, ok := s.mfaBySubject[key]; ok {
		cur := s.mfa[id]
		cur.SecretEnc = row.SecretEnc
		cur.Enabled = row.Enabled
		cur.UpdateTime = time.Now()
		return id, nil
	}
	id := s.alloc()
	cp := *row
	cp.ID = id
	now := time.Now()
	cp.CreateTime = now
	cp.UpdateTime = now
	s.mfa[id] = &cp
	s.mfaBySubject[key] = id
	return id, nil
}

// GetMFATOTP returns MFA TOTP for a subject.
func (s *Store) GetMFATOTP(_ context.Context, subjectType string, subjectID int64) (*entity.MFATOTP, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.mfaBySubject[subjectKey(subjectType, subjectID)]
	if !ok {
		return nil, nil
	}
	cp := *s.mfa[id]
	return &cp, nil
}

// CreateRecoveryCodes inserts recovery codes.
func (s *Store) CreateRecoveryCodes(_ context.Context, rows []*entity.RecoveryCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, row := range rows {
		id := s.alloc()
		cp := *row
		cp.ID = id
		cp.CreateTime = now
		s.recovery[id] = &cp
	}
	return nil
}

// InvalidateRecoveryCodes marks unused codes used for a subject.
func (s *Store) InvalidateRecoveryCodes(_ context.Context, subjectType string, subjectID int64, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, row := range s.recovery {
		if row.SubjectType == subjectType && row.SubjectID == subjectID && row.UsedAt == nil {
			t := at
			row.UsedAt = &t
		}
	}
	return nil
}

// ConsumeRecovery marks a matching unused code as used.
func (s *Store) ConsumeRecovery(_ context.Context, subjectType string, subjectID int64, codeHash string) (bool, error) {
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

// AppendLoginEvent appends an audit event.
func (s *Store) AppendLoginEvent(_ context.Context, row *entity.LoginEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *row
	cp.ID = s.alloc()
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now()
	}
	s.events = append(s.events, &cp)
	return nil
}

// LoginEvents returns recorded events (tests).
func (s *Store) LoginEvents() []*entity.LoginEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*entity.LoginEvent, len(s.events))
	copy(out, s.events)
	return out
}
