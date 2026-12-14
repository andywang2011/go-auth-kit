package refresh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"sync"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/session"
)

// maxRawRefreshBytes bounds a presented refresh token (ours are 128 hex chars).
const maxRawRefreshBytes = 1024

// SubjectChecker revalidates account status on refresh (optional).
type SubjectChecker interface {
	IsActive(ctx context.Context, subjectType string, subjectID int64) (bool, error)
}

// TokenPair is returned after issue/refresh.
type TokenPair struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int64
}

// Service rotates refresh tokens with reuse detection.
type Service struct {
	store    Store
	sessions *session.Service
	policy   authkit.SessionPolicy
	clock    authkit.Clock
	log      authkit.Logger
	check    SubjectChecker
	// familyLocks serializes concurrent Refresh within one token family.
	// Cross-family refreshes do not contend. Store.RevokeIfActive RowsAffected
	// remains the source of truth for races that slip past the lock.
	lockMu      sync.Mutex
	familyLocks map[string]*familyLock // only families being refreshed
}

// New constructs a refresh Service.
func New(store Store, sessions *session.Service, policy authkit.SessionPolicy, clock authkit.Clock, log authkit.Logger, check SubjectChecker) *Service {
	if clock == nil {
		clock = authkit.SystemClock{}
	}
	if log == nil {
		log = authkit.NopLogger{}
	}
	if policy.RefreshTTL <= 0 {
		policy.RefreshTTL = 30 * 24 * time.Hour
	}
	if policy.RefreshTokenBytes <= 0 {
		policy.RefreshTokenBytes = 64
	}
	return &Service{store: store, sessions: sessions, policy: policy, clock: clock, log: log, check: check}
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func newRaw(n int) (raw, hash string, err error) {
	b := make([]byte, n)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	raw = hex.EncodeToString(b)
	return raw, hashToken(raw), nil
}

func familyOf(row *Token) string {
	if row.FamilyID != "" {
		return row.FamilyID
	}
	return strconv.FormatInt(row.ID, 10)
}

type familyLock struct {
	sync.Mutex
	users int
}

// lockFamily locks one token family and returns the unlock func. The entry is
// removed when its last user is done.
func (s *Service) lockFamily(family string) func() {
	s.lockMu.Lock()
	if s.familyLocks == nil {
		s.familyLocks = map[string]*familyLock{}
	}
	l := s.familyLocks[family]
	if l == nil {
		l = &familyLock{}
		s.familyLocks[family] = l
	}
	l.users++
	s.lockMu.Unlock()
	l.Lock()
	return func() {
		l.Unlock()
		s.lockMu.Lock()
		if l.users--; l.users == 0 {
			delete(s.familyLocks, family)
		}
		s.lockMu.Unlock()
	}
}

// Issue creates an access session and optional refresh token.
func (s *Service) Issue(ctx context.Context, data session.Data, withRefresh bool, device, ip, ua string) (*TokenPair, error) {
	if s.sessions == nil {
		return nil, authkit.NewError(authkit.CodeInternal, "refresh: session service missing")
	}
	family := ""
	if withRefresh && s.store != nil {
		_, hash, err := newRaw(s.policy.RefreshTokenBytes)
		if err != nil {
			return nil, authkit.WrapError(authkit.CodeInternal, "generate refresh", err)
		}
		family = hash[:16]
		data.FamilyID = family
	}
	access, err := s.sessions.Issue(ctx, data)
	if err != nil {
		return nil, err
	}
	pair := &TokenPair{AccessToken: access, ExpiresIn: s.sessions.AccessTTLSeconds()}
	if !withRefresh || s.store == nil {
		return pair, nil
	}
	raw, hash, err := newRaw(s.policy.RefreshTokenBytes)
	if err != nil {
		return nil, authkit.WrapError(authkit.CodeInternal, "generate refresh", err)
	}
	if family == "" {
		family = hash[:16]
	}
	row := &Token{
		TokenHash:   hash,
		FamilyID:    family,
		SubjectType: data.SubjectType,
		SubjectID:   data.SubjectID,
		Device:      device,
		IP:          ip,
		UserAgent:   ua,
		ExpiresAt:   s.clock.Now().Add(s.policy.RefreshTTL),
	}
	if _, err := s.store.Create(ctx, row); err != nil {
		if s.sessions != nil {
			_ = s.sessions.Delete(ctx, data.SubjectType, access)
		}
		return nil, err
	}
	pair.RefreshToken = raw
	return pair, nil
}

// Refresh rotates a refresh token and issues a new access session.
func (s *Service) Refresh(ctx context.Context, rawRefresh, device, ip, ua string, newSession session.Data) (*TokenPair, error) {
	if s.store == nil || s.sessions == nil {
		return nil, authkit.NewError(authkit.CodeRefreshInvalid, "refresh store missing")
	}
	if rawRefresh == "" || len(rawRefresh) > maxRawRefreshBytes {
		return nil, authkit.NewError(authkit.CodeRefreshInvalid, "malformed refresh token")
	}
	hash := hashToken(rawRefresh)
	row, err := s.store.GetByHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	if row == nil || row.ID == 0 {
		return nil, authkit.NewError(authkit.CodeRefreshInvalid, "unknown refresh")
	}
	family := familyOf(row)
	unlock := s.lockFamily(family)
	defer unlock()

	// Re-load under the family lock so concurrent rotations see current state.
	row, err = s.store.GetByHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	if row == nil || row.ID == 0 {
		return nil, authkit.NewError(authkit.CodeRefreshInvalid, "unknown refresh")
	}
	// A token minted for one subject type (member) must not open a session of
	// another (admin) when both share a table; the caller names the type it
	// serves through newSession.SubjectType.
	if newSession.SubjectType != "" && newSession.SubjectType != row.SubjectType {
		return nil, authkit.NewError(authkit.CodeRefreshInvalid, "unknown refresh")
	}
	now := s.clock.Now()
	if row.ExpiresAt.Before(now) {
		return nil, authkit.NewError(authkit.CodeRefreshInvalid, "expired")
	}
	if row.RevokedAt != nil {
		if s.policy.ReuseDetection && row.ReplacedBy != nil {
			return nil, s.handleReuse(ctx, row, ip, ua)
		}
		return nil, authkit.NewError(authkit.CodeRefreshInvalid, "revoked")
	}
	if s.policy.RevalidateSubjectOnRefresh && s.check != nil {
		ok, err := s.check.IsActive(ctx, row.SubjectType, row.SubjectID)
		if err != nil {
			return nil, err
		}
		if !ok {
			_ = s.store.RevokeAllForSubject(ctx, row.SubjectType, row.SubjectID, now)
			if s.sessions != nil {
				_ = s.sessions.RevokeAll(ctx, row.SubjectType, row.SubjectID)
			}
			return nil, authkit.NewError(authkit.CodeTokenExpired, "subject inactive")
		}
	}

	newTok, newHash, err := newRaw(s.policy.RefreshTokenBytes)
	if err != nil {
		return nil, authkit.WrapError(authkit.CodeInternal, "generate refresh", err)
	}
	// Mint the access session first: once the old token is revoked the client
	// has nothing to retry with, so a failure here must leave it usable.
	newSession.SubjectType = row.SubjectType
	newSession.SubjectID = row.SubjectID
	newSession.FamilyID = family
	access, err := s.sessions.Issue(ctx, newSession)
	if err != nil {
		return nil, err
	}
	dropAccess := func() { _ = s.sessions.Delete(ctx, row.SubjectType, access) }
	newRow := &Token{
		TokenHash:   newHash,
		FamilyID:    family,
		SubjectType: row.SubjectType,
		SubjectID:   row.SubjectID,
		Device:      device,
		IP:          ip,
		UserAgent:   ua,
		ExpiresAt:   row.ExpiresAt,
	}
	newID, err := s.store.Create(ctx, newRow)
	if err != nil {
		dropAccess()
		return nil, err
	}
	affected, err := s.store.RevokeIfActive(ctx, row.ID, now, &newID)
	if err != nil {
		_, _ = s.store.RevokeIfActive(ctx, newID, now, nil)
		dropAccess()
		return nil, err
	}
	if affected != 1 {
		_, _ = s.store.RevokeIfActive(ctx, newID, now, nil)
		dropAccess()
		return nil, s.handleReuse(ctx, row, ip, ua)
	}
	return &TokenPair{
		AccessToken:  access,
		RefreshToken: newTok,
		ExpiresIn:    s.sessions.AccessTTLSeconds(),
	}, nil
}

func (s *Service) handleReuse(ctx context.Context, row *Token, ip, ua string) error {
	family := familyOf(row)
	now := s.clock.Now()
	// Reuse means the family is compromised: revoking it is the point of this
	// path, so a failure is logged loudly instead of being dropped.
	if err := s.store.RevokeFamily(ctx, family, now); err != nil {
		s.log.Error("refresh reuse: revoking family failed", "family_id", family, "err", err)
	}
	if s.sessions != nil {
		if err := s.sessions.RevokeAll(ctx, row.SubjectType, row.SubjectID); err != nil {
			s.log.Error("refresh reuse: revoking sessions failed", "subject_type", row.SubjectType, "subject_id", row.SubjectID, "err", err)
		}
	}
	s.log.Warn("refresh token reuse detected",
		"subject_type", row.SubjectType,
		"subject_id", row.SubjectID,
		"family_id", family,
		"ip", ip,
		"ua", ua,
	)
	return authkit.NewError(authkit.CodeRefreshInvalid, "refresh reuse")
}

// Logout deletes access and optionally revokes all refresh tokens.
//
// When subjectID is 0 the subject is read from the access session, including a
// session that has already gone idle (read with session.Peek before deleting).
// If that lookup fails because of a backend error, the error is returned instead
// of reporting success; use LogoutSession to also
// identify the subject through the refresh token.
func (s *Service) Logout(ctx context.Context, subjectType, accessToken string, subjectID int64) error {
	var sess *session.Data
	var lookupErr error
	if s.sessions != nil && accessToken != "" {
		// Peek, not Get: Get deletes an idle-expired session and returns nil, which
		// would lose the subject and leave its refresh tokens alive (S-087).
		sess, lookupErr = s.sessions.Peek(ctx, subjectType, accessToken)
		if sess != nil && subjectID == 0 {
			subjectID = sess.SubjectID
		}
		if err := s.sessions.Delete(ctx, subjectType, accessToken); err != nil && lookupErr == nil {
			lookupErr = err
		}
	}
	if subjectID == 0 {
		return lookupErr
	}
	if !s.policy.RevokeRefreshOnLogout || s.store == nil {
		return lookupErr
	}
	var err error
	if s.policy.LogoutScope == authkit.LogoutFamily && sess != nil && sess.FamilyID != "" {
		err = s.store.RevokeFamily(ctx, sess.FamilyID, s.clock.Now())
	} else {
		err = s.store.RevokeAllForSubject(ctx, subjectType, subjectID, s.clock.Now())
	}
	if err != nil {
		return err
	}
	return lookupErr
}

// LogoutSession logs out by access token and/or refresh token. Unlike Logout it
// does not need a live access session: when the access token is missing,
// expired by idle timeout or already deleted, the subject is resolved from the
// refresh token (a row of another subjectType is ignored) and all refresh tokens
// of that subject are revoked. A backend failure that leaves the subject unknown
// is returned as an error rather than reported as success.
func (s *Service) LogoutSession(ctx context.Context, subjectType, accessToken, rawRefresh string) error {
	var first error
	subjects := map[int64]struct{}{}
	var family string
	if s.sessions != nil && accessToken != "" {
		// Peek, not Get: remember the subject even when the access session has
		// gone idle, before Delete removes it (S-087).
		sess, err := s.sessions.Peek(ctx, subjectType, accessToken)
		if err != nil {
			first = err
		}
		if sess != nil {
			if sess.SubjectID != 0 {
				subjects[sess.SubjectID] = struct{}{}
			}
			family = sess.FamilyID
		}
		if derr := s.sessions.Delete(ctx, subjectType, accessToken); derr != nil && first == nil {
			first = derr
		}
	}
	if rawRefresh != "" && s.store != nil {
		row, err := s.store.GetByHash(ctx, hashToken(rawRefresh))
		if err != nil {
			if first == nil {
				first = err
			}
		} else if row != nil && row.ID != 0 && row.SubjectType == subjectType && row.SubjectID != 0 {
			subjects[row.SubjectID] = struct{}{}
			if family == "" {
				family = familyOf(row)
			}
		}
	}
	if len(subjects) == 0 || s.store == nil || !s.policy.RevokeRefreshOnLogout {
		return first
	}
	now := s.clock.Now()
	if s.policy.LogoutScope == authkit.LogoutFamily && family != "" && len(subjects) == 1 {
		if err := s.store.RevokeFamily(ctx, family, now); err != nil && first == nil {
			first = err
		}
		return first
	}
	for id := range subjects {
		if err := s.store.RevokeAllForSubject(ctx, subjectType, id, now); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// LogoutAll revokes all access + refresh sessions for a subject.
func (s *Service) LogoutAll(ctx context.Context, subjectType string, subjectID int64) error {
	var first error
	if s.sessions != nil {
		if err := s.sessions.RevokeAll(ctx, subjectType, subjectID); err != nil {
			first = err
		}
	}
	if s.store != nil {
		if err := s.store.RevokeAllForSubject(ctx, subjectType, subjectID, s.clock.Now()); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// RevokeAll clears access + refresh for a subject (password change / disable).
func (s *Service) RevokeAll(ctx context.Context, subjectType string, subjectID int64) error {
	var first error
	if s.sessions != nil {
		if err := s.sessions.RevokeAll(ctx, subjectType, subjectID); err != nil {
			first = err
		}
	}
	if s.policy.RevokeRefreshOnPasswordChange && s.store != nil {
		if err := s.store.RevokeAllForSubject(ctx, subjectType, subjectID, s.clock.Now()); err != nil && first == nil {
			first = err
		}
	}
	return first
}
