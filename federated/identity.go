package federated

import "time"

// Identity links a subject (account) to an external identity at a provider.
// (SubjectType, Provider, ProviderSub) is unique. It carries no persistence
// tags: IdentityStore implementations map it to their own row type.
type Identity struct {
	ID             int64
	SubjectType    string
	SubjectID      int64
	Provider       string
	ProviderFamily string
	ProviderSub    string
	// LinkKey is the cross-provider account-linking key within a family, if any.
	LinkKey *string
	// EmailEnc is the provider email, encrypted by the caller.
	EmailEnc *string
	// RefreshTokenEnc is the provider refresh token, encrypted by the caller.
	RefreshTokenEnc *string
	Nickname        string
	Avatar          string
	CreateTime      time.Time
	UpdateTime      time.Time
}
