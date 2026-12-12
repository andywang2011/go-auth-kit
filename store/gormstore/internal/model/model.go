// Package model holds the GORM row types of the auth tables. They are an
// implementation detail of store/gormstore: the public API speaks the domain
// types of refresh, mfa and authkit, never these structs. Table and column
// names must stay stable; new columns arrive through the embedded migrations.
package model

import "time"

// RefreshToken maps auth_refresh_token.
type RefreshToken struct {
	ID          int64      `gorm:"column:id;primaryKey"`
	TokenHash   string     `gorm:"column:token_hash"`
	FamilyID    string     `gorm:"column:family_id"`
	SubjectType string     `gorm:"column:subject_type"`
	SubjectID   int64      `gorm:"column:subject_id"`
	Device      string     `gorm:"column:device"`
	IP          string     `gorm:"column:ip"`
	UserAgent   string     `gorm:"column:user_agent"`
	ExpiresAt   time.Time  `gorm:"column:expires_at"`
	RevokedAt   *time.Time `gorm:"column:revoked_at"`
	ReplacedBy  *int64     `gorm:"column:replaced_by"`
	CreateTime  time.Time  `gorm:"column:create_time;->"`
}

// TableName returns auth_refresh_token.
func (RefreshToken) TableName() string { return "auth_refresh_token" }

// MFATOTP maps auth_mfa_totp.
type MFATOTP struct {
	ID          int64     `gorm:"column:id;primaryKey"`
	SubjectType string    `gorm:"column:subject_type"`
	SubjectID   int64     `gorm:"column:subject_id"`
	SecretEnc   string    `gorm:"column:secret_enc"`
	Enabled     int       `gorm:"column:enabled"`
	CreateTime  time.Time `gorm:"column:create_time;->"`
	UpdateTime  time.Time `gorm:"column:update_time;->"`
}

// TableName returns auth_mfa_totp.
func (MFATOTP) TableName() string { return "auth_mfa_totp" }

// RecoveryCode maps auth_recovery_code.
type RecoveryCode struct {
	ID          int64      `gorm:"column:id;primaryKey"`
	SubjectType string     `gorm:"column:subject_type"`
	SubjectID   int64      `gorm:"column:subject_id"`
	CodeHash    string     `gorm:"column:code_hash"`
	UsedAt      *time.Time `gorm:"column:used_at"`
	CreateTime  time.Time  `gorm:"column:create_time;->"`
}

// TableName returns auth_recovery_code.
func (RecoveryCode) TableName() string { return "auth_recovery_code" }

// LoginEvent maps auth_login_event.
type LoginEvent struct {
	ID          int64     `gorm:"column:id;primaryKey"`
	SubjectType string    `gorm:"column:subject_type"`
	Username    string    `gorm:"column:username"`
	Result      string    `gorm:"column:result"`
	ReasonCode  string    `gorm:"column:reason_code"`
	IP          string    `gorm:"column:ip"`
	UA          string    `gorm:"column:ua"`
	RequestID   string    `gorm:"column:request_id"`
	CreatedAt   time.Time `gorm:"column:created_at;->"`
}

// TableName returns auth_login_event.
func (LoginEvent) TableName() string { return "auth_login_event" }

// All lists every model, for AutoMigrate in tests.
func All() []any {
	return []any{&RefreshToken{}, &MFATOTP{}, &RecoveryCode{}, &LoginEvent{}}
}
