package model

import (
	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/refresh"
)

// RefreshFromDomain converts a domain token to its row.
func RefreshFromDomain(t *refresh.Token) *RefreshToken {
	if t == nil {
		return nil
	}
	return &RefreshToken{
		ID: t.ID, TokenHash: t.TokenHash, FamilyID: t.FamilyID, SubjectType: t.SubjectType,
		SubjectID: t.SubjectID, Device: t.Device, IP: t.IP, UserAgent: t.UserAgent,
		ExpiresAt: t.ExpiresAt, RevokedAt: t.RevokedAt, ReplacedBy: t.ReplacedBy, CreateTime: t.CreateTime,
	}
}

// ToDomain converts a row to the domain token.
func (r *RefreshToken) ToDomain() *refresh.Token {
	if r == nil {
		return nil
	}
	return &refresh.Token{
		ID: r.ID, TokenHash: r.TokenHash, FamilyID: r.FamilyID, SubjectType: r.SubjectType,
		SubjectID: r.SubjectID, Device: r.Device, IP: r.IP, UserAgent: r.UserAgent,
		ExpiresAt: r.ExpiresAt, RevokedAt: r.RevokedAt, ReplacedBy: r.ReplacedBy, CreateTime: r.CreateTime,
	}
}

// TOTPFromDomain converts a domain TOTP enrolment to its row.
func TOTPFromDomain(t *mfa.TOTP) *MFATOTP {
	if t == nil {
		return nil
	}
	enabled := 0
	if t.Enabled {
		enabled = 1
	}
	return &MFATOTP{
		ID: t.ID, SubjectType: t.SubjectType, SubjectID: t.SubjectID, SecretEnc: t.SecretEnc,
		Enabled: enabled, CreateTime: t.CreateTime, UpdateTime: t.UpdateTime,
	}
}

// ToDomain converts a row to the domain TOTP enrolment.
func (m *MFATOTP) ToDomain() *mfa.TOTP {
	if m == nil {
		return nil
	}
	return &mfa.TOTP{
		ID: m.ID, SubjectType: m.SubjectType, SubjectID: m.SubjectID, SecretEnc: m.SecretEnc,
		Enabled: m.Enabled == 1, CreateTime: m.CreateTime, UpdateTime: m.UpdateTime,
	}
}

// RecoveryFromDomain converts a domain recovery code to its row.
func RecoveryFromDomain(c *mfa.RecoveryCode) *RecoveryCode {
	return &RecoveryCode{
		ID: c.ID, SubjectType: c.SubjectType, SubjectID: c.SubjectID, CodeHash: c.CodeHash,
		UsedAt: c.UsedAt, CreateTime: c.CreateTime,
	}
}
