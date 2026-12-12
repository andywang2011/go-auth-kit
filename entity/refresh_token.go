package entity

import "time"

// RefreshToken maps auth_refresh_token.
type RefreshToken struct {
	ID          int64      `json:"id" gorm:"column:id;primaryKey"`
	TokenHash   string     `json:"token_hash" gorm:"column:token_hash"`
	FamilyID    string     `json:"family_id" gorm:"column:family_id"`
	SubjectType string     `json:"subject_type" gorm:"column:subject_type"`
	SubjectID   int64      `json:"subject_id" gorm:"column:subject_id"`
	Device      string     `json:"device" gorm:"column:device"`
	IP          string     `json:"ip" gorm:"column:ip"`
	UserAgent   string     `json:"user_agent" gorm:"column:user_agent"`
	ExpiresAt   time.Time  `json:"expires_at" gorm:"column:expires_at"`
	RevokedAt   *time.Time `json:"revoked_at" gorm:"column:revoked_at"`
	ReplacedBy  *int64     `json:"replaced_by" gorm:"column:replaced_by"`
	CreateTime  time.Time  `json:"create_time" gorm:"column:create_time;->"`
}

// TableName returns auth_refresh_token.
func (RefreshToken) TableName() string { return "auth_refresh_token" }

// Column names of auth_refresh_token.
const (
	AuthRefreshTokenColID          = "id"
	AuthRefreshTokenColTokenHash   = "token_hash"
	AuthRefreshTokenColFamilyID    = "family_id"
	AuthRefreshTokenColSubjectType = "subject_type"
	AuthRefreshTokenColSubjectID   = "subject_id"
	AuthRefreshTokenColDevice      = "device"
	AuthRefreshTokenColIP          = "ip"
	AuthRefreshTokenColUserAgent   = "user_agent"
	AuthRefreshTokenColExpiresAt   = "expires_at"
	AuthRefreshTokenColRevokedAt   = "revoked_at"
	AuthRefreshTokenColReplacedBy  = "replaced_by"
	AuthRefreshTokenColCreateTime  = "create_time"
)
