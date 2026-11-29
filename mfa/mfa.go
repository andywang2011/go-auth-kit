package mfa

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/entity"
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

// New constructs an MFA Service.
func New(policy authkit.MFAPolicy, totpStore TotpStore, codes RecoveryStore, tickets TicketStore, cipher Cipher, prov PolicyProvider, kv authkit.KV, keyPrefix string) *Service {
	if policy.TicketTTL <= 0 {
		policy.TicketTTL = 5 * time.Minute
	}
	if policy.RecoveryCodeCount <= 0 {
		policy.RecoveryCodeCount = 10
	}
	if policy.TicketConsume == "" {
		policy.TicketConsume = authkit.TicketVerifyFirst
	}
	if keyPrefix == "" {
		keyPrefix = "pro:web:"
	}
	if prov == nil {
		prov = StaticPolicy{EnforceAlways: policy.Enforce}
	}
	return &Service{policy: policy, totp: totpStore, codes: codes, tickets: tickets, cipher: cipher, prov: prov, kv: kv, prefix: keyPrefix}
}

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(code)))
	return hex.EncodeToString(sum[:])
}

func (s *Service) attemptKey(subjectType string, subjectID int64) string {
	return fmt.Sprintf("%smfa_fail:%s:%d", s.prefix, subjectType, subjectID)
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
	if existing != nil && existing.Enabled == 1 {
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
	enc, err := s.cipher.Encrypt([]byte(key.Secret()))
	if err != nil {
		return "", "", authkit.WrapError(authkit.CodeInternal, "encrypt secret", err)
	}
	_, err = s.totp.Upsert(ctx, &entity.MFATOTP{
		SubjectType: subjectType,
		SubjectID:   subjectID,
		SecretEnc:   enc,
		Enabled:     0,
	})
	if err != nil {
		return "", "", err
	}
	return key.URL(), key.Secret(), nil
}

// Enable verifies a TOTP code, marks enabled, and issues recovery codes.
func (s *Service) Enable(ctx context.Context, subjectType string, subjectID int64, code string) (recovery []string, err error) {
	ok, err := s.verifyTOTP(ctx, subjectType, subjectID, code)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, authkit.NewError(authkit.CodeMFAInvalid, "invalid totp")
	}
	row, err := s.totp.GetBySubject(ctx, subjectType, subjectID)
	if err != nil || row == nil {
		return nil, authkit.NewError(authkit.CodeNotFound, "mfa not setup")
	}
	row.Enabled = 1
	if _, err := s.totp.Upsert(ctx, row); err != nil {
		return nil, err
	}
	if s.policy.InvalidateRecoveryOnEnable && s.codes != nil {
		_ = s.codes.InvalidateBySubject(ctx, subjectType, subjectID)
	}
	return s.issueRecovery(ctx, subjectType, subjectID)
}

func (s *Service) issueRecovery(ctx context.Context, subjectType string, subjectID int64) ([]string, error) {
	plain := make([]string, 0, s.policy.RecoveryCodeCount)
	rows := make([]*entity.RecoveryCode, 0, s.policy.RecoveryCodeCount)
	for i := 0; i < s.policy.RecoveryCodeCount; i++ {
		b := make([]byte, 5)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		code := hex.EncodeToString(b)
		plain = append(plain, code)
		rows = append(rows, &entity.RecoveryCode{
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

func (s *Service) verifyTOTP(ctx context.Context, subjectType string, subjectID int64, code string) (bool, error) {
	row, err := s.totp.GetBySubject(ctx, subjectType, subjectID)
	if err != nil || row == nil || row.SecretEnc == "" {
		return false, err
	}
	plain, err := s.cipher.Decrypt(row.SecretEnc)
	if err != nil {
		return false, authkit.WrapError(authkit.CodeInternal, "decrypt secret", err)
	}
	return totp.Validate(strings.TrimSpace(code), string(plain)), nil
}

// Verify checks TOTP or recovery code for an already-authenticated subject.
func (s *Service) Verify(ctx context.Context, subjectType string, subjectID int64, code string) error {
	if err := s.checkBrute(ctx, subjectType, subjectID); err != nil {
		return err
	}
	ok, err := s.verifyTOTP(ctx, subjectType, subjectID, code)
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
	_ = s.recordBrute(ctx, subjectType, subjectID)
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
		return "", 0, err
	}
	if s.policy.TicketConsume != authkit.TicketConsumeFirst {
		if _, err := s.tickets.Consume(ctx, ticket); err != nil {
			return "", 0, err
		}
	}
	return payload.SubjectType, payload.SubjectID, nil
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
	return row == nil || row.Enabled != 1, nil
}

func (s *Service) checkBrute(ctx context.Context, subjectType string, subjectID int64) error {
	if s.kv == nil {
		return nil
	}
	v, err := s.kv.Get(ctx, s.attemptKey(subjectType, subjectID))
	if err != nil || len(v) == 0 {
		return nil
	}
	// lock key style: if value is "lock" treat as locked — use same key with high count
	n := 0
	fmt.Sscanf(string(v), "%d", &n)
	if n >= 10 {
		return authkit.NewError(authkit.CodeAccountLocked, "mfa attempts exceeded")
	}
	return nil
}

func (s *Service) recordBrute(ctx context.Context, subjectType string, subjectID int64) error {
	if s.kv == nil {
		return nil
	}
	_, err := s.kv.IncrWithTTL(ctx, s.attemptKey(subjectType, subjectID), 15*time.Minute)
	return err
}

func (s *Service) clearBrute(ctx context.Context, subjectType string, subjectID int64) {
	if s.kv == nil {
		return
	}
	_ = s.kv.Del(ctx, s.attemptKey(subjectType, subjectID))
}
