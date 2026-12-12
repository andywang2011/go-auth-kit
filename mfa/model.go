package mfa

import "time"

// TOTP is a subject's TOTP enrolment. SecretEnc is the secret encrypted with
// the Cipher; the plaintext secret is never stored. It carries no persistence
// tags: storage adapters map it to their own row type.
type TOTP struct {
	ID          int64
	SubjectType string
	SubjectID   int64
	SecretEnc   string
	Enabled     bool
	CreateTime  time.Time
	UpdateTime  time.Time
}

// RecoveryCode is a single-use MFA recovery code. Only its hash is stored.
type RecoveryCode struct {
	ID          int64
	SubjectType string
	SubjectID   int64
	CodeHash    string
	UsedAt      *time.Time
	CreateTime  time.Time
}
