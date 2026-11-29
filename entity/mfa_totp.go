package entity

import "time"

// MFATOTP maps auth_mfa_totp.
type MFATOTP struct {
	ID          int64     `json:"id" gorm:"column:id;primaryKey"`
	SubjectType string    `json:"subject_type" gorm:"column:subject_type"`
	SubjectID   int64     `json:"subject_id" gorm:"column:subject_id"`
	SecretEnc   string    `json:"secret_enc" gorm:"column:secret_enc"`
	Enabled     int       `json:"enabled" gorm:"column:enabled"`
	CreateTime  time.Time `json:"create_time" gorm:"column:create_time;->"`
	UpdateTime  time.Time `json:"update_time" gorm:"column:update_time;->"`
}

// TableName returns auth_mfa_totp.
func (MFATOTP) TableName() string { return "auth_mfa_totp" }
