package entity

import "time"

// Verification maps auth_verification.
type Verification struct {
	ID          int64      `json:"id" gorm:"column:id;primaryKey"`
	SubjectType string     `json:"subject_type" gorm:"column:subject_type"`
	SubjectID   int64      `json:"subject_id" gorm:"column:subject_id"`
	Purpose     string     `json:"purpose" gorm:"column:purpose"`
	TargetBidx  string     `json:"target_bidx" gorm:"column:target_bidx"`
	CodeHash    string     `json:"code_hash" gorm:"column:code_hash"`
	ExpiresAt   time.Time  `json:"expires_at" gorm:"column:expires_at"`
	UsedAt      *time.Time `json:"used_at" gorm:"column:used_at"`
	Attempts    int        `json:"attempts" gorm:"column:attempts"`
	CreateTime  time.Time  `json:"create_time" gorm:"column:create_time;->"`
}

// TableName returns auth_verification.
func (Verification) TableName() string { return "auth_verification" }
