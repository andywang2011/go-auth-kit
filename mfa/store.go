package mfa

import (
	"context"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
)

// Cipher encrypts TOTP secrets at rest. aad binds the ciphertext to its owner;
// go-crypto/field.Cipher satisfies this interface.
type Cipher interface {
	Encrypt(plain []byte, aad string) (string, error)
	Decrypt(ciphertext, aad string) ([]byte, error)
}

// TotpStore persists auth_mfa_totp rows.
type TotpStore interface {
	GetBySubject(ctx context.Context, subjectType string, subjectID int64) (*entity.MFATOTP, error)
	Upsert(ctx context.Context, row *entity.MFATOTP) (int64, error)
}

// RecoveryStore persists recovery codes (hashes only).
type RecoveryStore interface {
	CreateMany(ctx context.Context, rows []*entity.RecoveryCode) error
	Consume(ctx context.Context, subjectType string, subjectID int64, codeHash string) (bool, error)
	InvalidateBySubject(ctx context.Context, subjectType string, subjectID int64) error
}

// TicketPayload is stored under an MFA ticket key.
type TicketPayload struct {
	SubjectType string `json:"subject_type"`
	SubjectID   int64  `json:"subject_id"`
}

// TicketStore issues and consumes one-time MFA tickets in KV.
type TicketStore interface {
	Issue(ctx context.Context, subjectType string, subjectID int64, ttl time.Duration) (ticket string, err error)
	Get(ctx context.Context, ticket string) (*TicketPayload, error)
	Consume(ctx context.Context, ticket string) (*TicketPayload, error)
}

// PolicyProvider returns whether MFA is enforced for a subject (admin_config etc.).
type PolicyProvider interface {
	Enforce(ctx context.Context, subjectType string, subjectID int64) (bool, error)
}

// StaticPolicy always returns the fixed Enforce value.
type StaticPolicy struct{ EnforceAlways bool }

// Enforce implements PolicyProvider.
func (s StaticPolicy) Enforce(context.Context, string, int64) (bool, error) {
	return s.EnforceAlways, nil
}
