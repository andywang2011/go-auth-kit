package federated

import (
	"context"
	"errors"
	"time"

	"github.com/andywang2011/go-auth-kit/entity"
)

// StatePayload is stored for OAuth/SSO round-trips.
type StatePayload struct {
	Provider     string `json:"provider"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	RedirectURI  string `json:"redirect_uri"`
	Intent       string `json:"intent"` // login | bind
	SubjectType  string `json:"subject_type"`
	SubjectID    int64  `json:"subject_id"` // set for bind intent
}

// StateStore persists one-time OAuth state.
type StateStore interface {
	Put(ctx context.Context, state string, p StatePayload, ttl time.Duration) error
	Take(ctx context.Context, state string) (*StatePayload, error) // get+delete
}

// BindTicket is issued when email collision requires ownership proof.
type BindTicket struct {
	Provider    string `json:"provider"`
	ProviderSub string `json:"provider_sub"`
	Email       string `json:"email"`
	ProfileJSON string `json:"profile_json"`
	SubjectType string `json:"subject_type"`
}

// BindTicketStore stores bind confirmation tickets.
type BindTicketStore interface {
	Put(ctx context.Context, ticket string, t BindTicket, ttl time.Duration) error
	Take(ctx context.Context, ticket string) (*BindTicket, error)
}

// ErrIdentityExists is what IdentityStore.Create must return (wrapped is fine)
// when the (subject_type, provider, provider_sub) unique key is already taken.
// Service uses it to resolve concurrent first logins: the loser re-reads and
// signs in as the winner's subject instead of failing or creating a second account.
var ErrIdentityExists = errors.New("federated: identity already exists")

// IdentityStore persists auth_identity rows. Create must enforce uniqueness of
// (subject_type, provider, provider_sub) and report a violation as ErrIdentityExists.
type IdentityStore interface {
	Create(ctx context.Context, row *entity.Identity) (int64, error)
	GetByProviderSub(ctx context.Context, subjectType, provider, providerSub string) (*entity.Identity, error)
	GetByLinkKey(ctx context.Context, subjectType, family, linkKey string) (*entity.Identity, error)
	ListBySubject(ctx context.Context, subjectType string, subjectID int64) ([]*entity.Identity, error)
	// Delete removes the row matching subject_type + subject_id + id and returns
	// the number of rows removed; 0 means no such identity for that subject.
	Delete(ctx context.Context, subjectType string, subjectID, id int64) (int64, error)
	CountLoginMethods(ctx context.Context, subjectType string, subjectID int64) (int, error)
}
