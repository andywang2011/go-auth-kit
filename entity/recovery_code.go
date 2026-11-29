package entity

import "time"

// RecoveryCode maps auth_recovery_code.
type RecoveryCode struct {
	ID          int64      `json:"id" gorm:"column:id;primaryKey"`
	SubjectType string     `json:"subject_type" gorm:"column:subject_type"`
	SubjectID   int64      `json:"subject_id" gorm:"column:subject_id"`
	CodeHash    string     `json:"code_hash" gorm:"column:code_hash"`
	UsedAt      *time.Time `json:"used_at" gorm:"column:used_at"`
	CreateTime  time.Time  `json:"create_time" gorm:"column:create_time;->"`
}

// TableName returns auth_recovery_code.
func (RecoveryCode) TableName() string { return "auth_recovery_code" }
