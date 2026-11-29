package entity

import "time"

// Identity maps auth_identity.
type Identity struct {
	ID              int64     `json:"id" gorm:"column:id;primaryKey"`
	SubjectType     string    `json:"subject_type" gorm:"column:subject_type"`
	SubjectID       int64     `json:"subject_id" gorm:"column:subject_id"`
	Provider        string    `json:"provider" gorm:"column:provider"`
	ProviderFamily  string    `json:"provider_family" gorm:"column:provider_family"`
	ProviderSub     string    `json:"provider_sub" gorm:"column:provider_sub"`
	LinkKey         *string   `json:"link_key" gorm:"column:link_key"`
	EmailEnc        *string   `json:"email_enc" gorm:"column:email_enc"`
	RefreshTokenEnc *string   `json:"-" gorm:"column:refresh_token_enc"`
	Nickname        string    `json:"nickname" gorm:"column:nickname"`
	Avatar          string    `json:"avatar" gorm:"column:avatar"`
	CreateTime      time.Time `json:"create_time" gorm:"column:create_time;->"`
	UpdateTime      time.Time `json:"update_time" gorm:"column:update_time;->"`
}

// TableName returns auth_identity.
func (Identity) TableName() string { return "auth_identity" }
