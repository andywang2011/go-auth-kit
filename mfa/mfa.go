package mfa

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-crypto/field"
	"github.com/pquerna/otp/totp"
)

// Service orchestrates TOTP MFA.
type Service struct {
	policy  authkit.MFAPolicy
	totp    TotpStore
	codes   RecoveryStore
	tickets TicketStore
	cipher  Cipher
	prov    PolicyProvider
	kv      authkit.KV // brute-force counters
	prefix  string
}

// New constructs an MFA Service. codes may be nil: recovery codes are then
// switched off (Enable returns none, Verify accepts only TOTP).
// RecoveryCodeCount <= 0 means 10 codes when codes is set.
func New(policy authkit.MFAPolicy, totpStore TotpStore, codes RecoveryStore, tickets TicketStore, cipher Cipher, prov PolicyProvider, kv authkit.KV, keyPrefix string) *Service {
	if policy.TicketTTL <= 0 {
		policy.TicketTTL = 5 * time.Minute
	}
	if policy.RecoveryCodeCount <= 0 {
		policy.RecoveryCodeCount = 10
	}
	if policy.TicketMaxFails <= 0 {
		policy.TicketMaxFails = 5
	}
	if policy.MaxAttempts <= 0 {
		policy.MaxAttempts = 10
	}
	if policy.AttemptWindow <= 0 {
		policy.AttemptWindow = 15 * time.Minute
	}
	if policy.TicketConsume == "" {
		policy.TicketConsume = authkit.TicketVerifyFirst
	}
	if keyPrefix == "" {
		keyPrefix = authkit.DefaultKeyPrefix
	}
	if prov == nil {
		prov = StaticPolicy{EnforceAlways: policy.Enforce}
	}
	return &Service{policy: policy, totp: totpStore, codes: codes, tickets: tickets, cipher: cipher, prov: prov, kv: kv, prefix: keyPrefix}
}

// recoveryCodeBytes is the entropy of one recovery code (80 bits). The stored
// hash is an unsalted SHA-256, so the code itself must be too large to
// brute-force offline if the table leaks.
const recoveryCodeBytes = 10

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))))
	return hex.EncodeToString(sum[:])
}

func (s *Service) attemptKey(subjectType string, subjectID int64) string {
	return fmt.Sprintf("%smfa_fail:%s:%d", s.prefix, subjectType, subjectID)
}

func (s *Service) ticketFailKey(ticket string) string {
	return fmt.Sprintf("%smfa_ticket_fail:%s", s.prefix, ticket)
}

func (s *Service) usedStepKey(subjectType string, subjectID int64, step int64) string {
	return fmt.Sprintf("%smfa_totp_used:%s:%d:%d", s.prefix, subjectType, subjectID, step)
}

// Setup generates a TOTP secret (encrypted). Does not enable until Enable.
// Existing unfinished rows are updated; enabled bindings are not overwritten.
func (s *Service) Setup(ctx context.Context, subjectType string, subjectID int64, accountName string) (otpauthURL, secret string, err error) {
	if s.cipher == nil || !s.policy.TOTPEnabled {
		return "", "", authkit.NewError(authkit.CodeForbidden, "mfa disabled")
	}
	existing, err := s.totp.GetBySubject(ctx, subjectType, subjectID)
	if err != nil {
		return "", "", err
	}
	if existing != nil && existing.Enabled {
		return "", "", authkit.NewError(authkit.CodeForbidden, "mfa already enabled")
	}
	issuer := s.policy.Issuer
	if issuer == "" {
		issuer = "app"
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: issuer, AccountName: accountName})
	if err != nil {
		return "", "", authkit.WrapError(authkit.CodeInternal, "totp generate", err)
	}
	enc, err := s.cipher.Encrypt([]byte(key.Secret()), secretAAD(subjectType, subjectID))
	if err != nil {
		return "", "", authkit.WrapError(authkit.CodeInternal, "encrypt secret", err)
	}
	_, err = s.totp.Upsert(ctx, &TOTP{
		SubjectType: subjectType,
		SubjectID:   subjectID,
		SecretEnc:   enc,
		Enabled:     false,
	})
	if err != nil {
		return "", "", err
	}
	return key.URL(), key.Secret(), nil
}

// Enable verifies a TOTP code, marks enabled, and issues recovery codes.
func (s *Service) Enable(ctx context.Context, subjectType string, subjectID int64, code string) (recovery []string, err error) {
	if !s.policy.TOTPEnabled {
		return nil, authkit.NewError(authkit.CodeForbidden, "totp disabled")
	}
	// Enabling is a code check like any other: count it against the same budget.
	if err := s.claimAttempt(ctx, subjectType, subjectID); err != nil {
		return nil, err
	}
	ok, err := s.verifyTOTP(ctx, subjectType, subjectID, code, false)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, authkit.NewError(authkit.CodeMFAInvalid, "invalid totp")
	}
	s.clearBrute(ctx, subjectType, subjectID)
	row, err := s.totp.GetBySubject(ctx, subjectType, subjectID)
	if err != nil || row == nil {
		return nil, authkit.NewError(authkit.CodeNotFound, "mfa not setup")
	}
	row.Enabled = true
	if _, err := s.totp.Upsert(ctx, row); err != nil {
		return nil, err
	}
	if s.codes == nil {
		return nil, nil // recovery codes are switched off
	}
	if s.policy.InvalidateRecoveryOnEnable {
		// Fail closed: old codes left valid next to new ones would defeat the reset.
		if err := s.codes.InvalidateBySubject(ctx, subjectType, subjectID); err != nil {
			return nil, err
		}
	}
	return s.issueRecovery(ctx, subjectType, subjectID)
}

// RegenerateRecovery invalidates every unused recovery code of an enrolled
// subject and returns a fresh batch. The caller must have re-authenticated the
// subject first (a fresh Verify or the password): this call checks nothing.
// With no RecoveryStore it returns CodeForbidden.
func (s *Service) RegenerateRecovery(ctx context.Context, subjectType string, subjectID int64) ([]string, error) {
	if s.codes == nil {
		return nil, authkit.NewError(authkit.CodeForbidden, "recovery codes disabled")
	}
	row, err := s.totp.GetBySubject(ctx, subjectType, subjectID)
	if err != nil {
		return nil, err
	}
	if row == nil || !row.Enabled {
		return nil, authkit.NewError(authkit.CodeMFASetupRequired, "mfa not enabled")
	}
	if err := s.codes.InvalidateBySubject(ctx, subjectType, subjectID); err != nil {
		return nil, err
	}
	return s.issueRecovery(ctx, subjectType, subjectID)
}

// Disable removes a subject's second factor: the TOTP secret is wiped (not just
// flagged off) and every unused recovery code is invalidated. The caller must
// have re-authenticated the subject first, and should end the subject's
// sessions afterwards. A subject with no enrolment returns CodeNotFound.
func (s *Service) Disable(ctx context.Context, subjectType string, subjectID int64) error {
	row, err := s.totp.GetBySubject(ctx, subjectType, subjectID)
	if err != nil {
		return err
	}
	if row == nil {
		return authkit.NewError(authkit.CodeNotFound, "mfa not setup")
	}
	row.Enabled = false
	row.SecretEnc = ""
	if _, err := s.totp.Upsert(ctx, row); err != nil {
		return err
	}
	if s.codes != nil {
		return s.codes.InvalidateBySubject(ctx, subjectType, subjectID)
	}
	return nil
}

func (s *Service) issueRecovery(ctx context.Context, subjectType string, subjectID int64) ([]string, error) {
	plain := make([]string, 0, s.policy.RecoveryCodeCount)
	rows := make([]*RecoveryCode, 0, s.policy.RecoveryCodeCount)
	for i := 0; i < s.policy.RecoveryCodeCount; i++ {
		b := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		code := hex.EncodeToString(b)
		plain = append(plain, code)
		rows = append(rows, &RecoveryCode{
			SubjectType: subjectType,
			SubjectID:   subjectID,
			CodeHash:    hashCode(code),
		})
	}
	if err := s.codes.CreateMany(ctx, rows); err != nil {
		return nil, err
	}
	return plain, nil
}

// verifyTOTP checks code against the stored secret. A login-time check
// (requireEnabled) only trusts a finished enrolment: a secret from an
// abandoned Setup must not open a login.
func (s *Service) verifyTOTP(ctx context.Context, subjectType string, subjectID int64, code string, requireEnabled bool) (bool, error) {
	row, err := s.totp.GetBySubject(ctx, subjectType, subjectID)
	if err != nil || row == nil || row.SecretEnc == "" {
		return false, err
	}
	if requireEnabled && !row.Enabled {
		return false, nil
	}
	plain, err := s.cipher.Decrypt(row.SecretEnc, secretAAD(subjectType, subjectID))
	if err != nil {
		return false, authkit.WrapError(authkit.CodeInternal, "decrypt secret", err)
	}
	trimmed := strings.TrimSpace(code)
	now := time.Now()
	for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		stepTime := now.Add(offset)
		want, err := totp.GenerateCode(string(plain), stepTime)
		if err != nil {
			return false, authkit.WrapError(authkit.CodeInternal, "totp generate", err)
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(trimmed)) != 1 {
			continue
		}
		if err := s.markTOTPUsed(ctx, subjectType, subjectID, stepTime.Unix()/30); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// Verify checks TOTP or recovery code for an already-authenticated subject.
// Every call first claims an attempt with one atomic INCR; once the counter
// exceeds Policy.MaxAttempts the code is not evaluated (CodeAccountLocked).
// Without a KV the call fails closed with CodeBusy.
func (s *Service) Verify(ctx context.Context, subjectType string, subjectID int64, code string) error {
	if err := s.claimAttempt(ctx, subjectType, subjectID); err != nil {
		return err
	}
	ok, err := s.verifyTOTP(ctx, subjectType, subjectID, code, true)
	if err != nil {
		return err
	}
	if ok {
		s.clearBrute(ctx, subjectType, subjectID)
		return nil
	}
	if s.codes != nil {
		used, err := s.codes.Consume(ctx, subjectType, subjectID, hashCode(code))
		if err != nil {
			return err
		}
		if used {
			s.clearBrute(ctx, subjectType, subjectID)
			return nil
		}
	}
	return authkit.NewError(authkit.CodeMFAInvalid, "invalid mfa")
}

// IssueTicket stores a pending MFA ticket after password login.
func (s *Service) IssueTicket(ctx context.Context, subjectType string, subjectID int64) (string, error) {
	if s.tickets == nil {
		if s.policy.FailClosedMissingTicket {
			return "", authkit.NewError(authkit.CodeMFARequired, "ticket store missing")
		}
		return "", nil
	}
	return s.tickets.Issue(ctx, subjectType, subjectID, s.policy.TicketTTL)
}

// VerifyTicket verifies MFA for a login ticket.
// Default TicketConsume=verify_first: peek, verify, then consume (failed verify does not burn ticket).
func (s *Service) VerifyTicket(ctx context.Context, ticket, code string) (subjectType string, subjectID int64, err error) {
	if s.tickets == nil {
		return "", 0, authkit.NewError(authkit.CodeMFARequired, "ticket store missing")
	}
	var payload *TicketPayload
	if s.policy.TicketConsume == authkit.TicketConsumeFirst {
		payload, err = s.tickets.Consume(ctx, ticket)
	} else {
		payload, err = s.tickets.Get(ctx, ticket)
	}
	if err != nil {
		return "", 0, err
	}
	if payload == nil {
		return "", 0, authkit.NewError(authkit.CodeMFAInvalid, "ticket missing")
	}
	if err := s.Verify(ctx, payload.SubjectType, payload.SubjectID, code); err != nil {
		if authkit.CodeOf(err) == authkit.CodeMFAInvalid || authkit.CodeOf(err) == authkit.CodeAccountLocked {
			_, _ = s.RecordTicketFailure(ctx, ticket)
		}
		return "", 0, err
	}
	if s.policy.TicketConsume != authkit.TicketConsumeFirst {
		consumed, err := s.tickets.Consume(ctx, ticket)
		if err != nil {
			return "", 0, err
		}
		if consumed == nil || consumed.SubjectType != payload.SubjectType || consumed.SubjectID != payload.SubjectID {
			return "", 0, ErrTicketGone
		}
	}
	return payload.SubjectType, payload.SubjectID, nil
}

// RecordTicketFailure increments the MFA ticket failure counter and burns the ticket at the limit.
func (s *Service) RecordTicketFailure(ctx context.Context, ticket string) (bool, error) {
	if s.kv == nil || ticket == "" {
		return false, nil
	}
	n, err := s.kv.IncrWithTTL(ctx, s.ticketFailKey(ticket), s.policy.TicketTTL)
	if err != nil {
		return false, authkit.WrapError(authkit.CodeBusy, "record mfa ticket failure", err)
	}
	if n < int64(s.policy.TicketMaxFails) {
		return false, nil
	}
	if s.tickets != nil {
		_, _ = s.tickets.Consume(ctx, ticket)
	}
	return true, nil
}

// NeedsSetup reports Enforce && no enabled TOTP.
func (s *Service) NeedsSetup(ctx context.Context, subjectType string, subjectID int64) (bool, error) {
	enforced, err := s.prov.Enforce(ctx, subjectType, subjectID)
	if err != nil || !enforced {
		return false, err
	}
	row, err := s.totp.GetBySubject(ctx, subjectType, subjectID)
	if err != nil {
		return false, err
	}
	return row == nil || !row.Enabled, nil
}

// claimAttempt atomically increments the attempt counter and rejects once the
// returned value exceeds MaxAttempts, so concurrent guesses cannot all pass a
// stale read.
func (s *Service) claimAttempt(ctx context.Context, subjectType string, subjectID int64) error {
	if s.kv == nil {
		return authkit.NewError(authkit.CodeBusy, "mfa kv required for brute-force limit")
	}
	n, err := s.kv.IncrWithTTL(ctx, s.attemptKey(subjectType, subjectID), s.policy.AttemptWindow)
	if err != nil {
		return authkit.WrapError(authkit.CodeBusy, "record mfa attempt", err)
	}
	if n > int64(s.policy.MaxAttempts) {
		return authkit.NewError(authkit.CodeAccountLocked, "mfa attempts exceeded")
	}
	return nil
}

func (s *Service) clearBrute(ctx context.Context, subjectType string, subjectID int64) {
	if s.kv == nil {
		return
	}
	_ = s.kv.Del(ctx, s.attemptKey(subjectType, subjectID))
}

func (s *Service) markTOTPUsed(ctx context.Context, subjectType string, subjectID int64, step int64) error {
	if s.kv == nil {
		// Fail closed: without KV there is no replay protection for TOTP steps.
		return authkit.NewError(authkit.CodeBusy, "mfa kv required for totp replay protection")
	}
	ok, err := s.kv.SetNX(ctx, s.usedStepKey(subjectType, subjectID, step), []byte("1"), 90*time.Second)
	if err != nil {
		return authkit.WrapError(authkit.CodeBusy, "record totp replay guard", err)
	}
	if !ok {
		return authkit.NewError(authkit.CodeMFAInvalid, "totp code reused")
	}
	return nil
}

// secretAAD binds a TOTP secret to its owner, so a ciphertext copied onto
// another subject's row does not decrypt.
func secretAAD(subjectType string, subjectID int64) string {
	return field.Context("auth_mfa_totp.secret", subjectType, strconv.FormatInt(subjectID, 10))
}
