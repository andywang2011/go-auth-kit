package refresh

import "time"

// Token is a stored refresh token. Only the hash of the opaque token value is
// persisted, never the value itself. It carries no persistence tags: storage
// adapters (store/gormstore, or your own) map it to their own row type.
type Token struct {
	ID          int64
	TokenHash   string
	FamilyID    string
	SubjectType string
	SubjectID   int64
	Device      string
	IP          string
	UserAgent   string
	ExpiresAt   time.Time
	RevokedAt   *time.Time
	ReplacedBy  *int64
	CreateTime  time.Time
}
