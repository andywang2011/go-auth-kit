package entity

import "time"

// LoginEvent maps auth_login_event (admin audit sink).
type LoginEvent struct {
	ID          int64     `json:"id" gorm:"column:id;primaryKey"`
	SubjectType string    `json:"subject_type" gorm:"column:subject_type"`
	Username    string    `json:"username" gorm:"column:username"`
	Result      string    `json:"result" gorm:"column:result"`
	ReasonCode  string    `json:"reason_code" gorm:"column:reason_code"`
	IP          string    `json:"ip" gorm:"column:ip"`
	UA          string    `json:"ua" gorm:"column:ua"`
	RequestID   string    `json:"request_id" gorm:"column:request_id"`
	CreatedAt   time.Time `json:"created_at" gorm:"column:created_at;->"`
}

// TableName returns auth_login_event.
func (LoginEvent) TableName() string { return "auth_login_event" }

// Login result values.
const (
	LoginResultSuccess = "success"
	LoginResultFail    = "fail"
)
