package federated

import (
	"context"
	"encoding/json"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
)

// StatePayload is what a browser OAuth/OIDC/SSO flow keeps server-side between
// the redirect to the identity provider and the callback.
type StatePayload struct {
	Provider     string `json:"provider"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	RedirectURI  string `json:"redirect_uri"`
	Intent       string `json:"intent"` // login | bind
	SubjectType  string `json:"subject_type"`
	SubjectID    int64  `json:"subject_id"` // set for bind intent
}

// StateStore keeps one-time OAuth state: Take returns a value at most once.
type StateStore interface {
	Put(ctx context.Context, state string, p StatePayload, ttl time.Duration) error
	Take(ctx context.Context, state string) (*StatePayload, error) // get+delete
}

// KVStateStore is a StateStore over authkit.KV. The KV must implement
// GetDel (redisstore and memstore do), so a state is consumed exactly once.
type KVStateStore struct {
	KV     authkit.KV
	Prefix string // default authkit.DefaultKeyPrefix
}

var _ StateStore = (*KVStateStore)(nil)

func (s *KVStateStore) key(state string) string {
	return prefixOr(s.Prefix) + "oauth:state:" + state
}

// Put stores state for ttl.
func (s *KVStateStore) Put(ctx context.Context, state string, p StatePayload, ttl time.Duration) error {
	if !validOpaque(state) {
		return authkit.NewError(authkit.CodeInvalidParam, "federated: state must be 16-128 URL-safe characters")
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.KV.Set(ctx, s.key(state), b, ttl)
}

// Take returns and deletes state. An unknown, expired, already taken or
// malformed state returns (nil, nil).
func (s *KVStateStore) Take(ctx context.Context, state string) (*StatePayload, error) {
	if !validOpaque(state) {
		return nil, nil
	}
	raw, err := takeOnce(ctx, s.KV, s.key(state))
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var p StatePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}
