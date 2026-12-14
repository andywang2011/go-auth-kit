package federated

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-oidc/provider"
)

// Result is returned after a successful federated login.
type Result struct {
	SubjectType string
	SubjectID   int64
	IsNew       bool
	BindTicket  string // set when email collision requires confirm
	Profile     *provider.Profile
}

// ProviderRegistry is the subset of go-oidc Registry used here.
type ProviderRegistry interface {
	Get(name string) (provider.Provider, error)
}

// Service orchestrates federated login.
type Service struct {
	policy     authkit.FederatedPolicy
	registry   ProviderRegistry
	states     StateStore
	binds      BindTicketStore
	identities IdentityStore
	accounts   authkit.AccountStore
	subject    string
	tx         TxRunner
}

// New constructs a federated Service.
func New(policy authkit.FederatedPolicy, subject string, registry ProviderRegistry, states StateStore, binds BindTicketStore, identities IdentityStore, accounts authkit.AccountStore) *Service {
	if policy.StateTTL <= 0 {
		policy.StateTTL = 10 * time.Minute
	}
	if subject == "" {
		subject = authkit.SubjectMember
	}
	return &Service{policy: policy, subject: subject, registry: registry, states: states, binds: binds, identities: identities, accounts: accounts}
}

// TxRunner runs fn in one database transaction: fn's error rolls it back, nil
// commits. Stores that take part must pick the transaction up from the ctx
// passed to fn (for example a gorm *DB carried in the context).
type TxRunner interface {
	InTx(ctx context.Context, fn func(ctx context.Context) error) error
}

// WithTx makes auto-register create the account and its identity row in one
// transaction. Without it the two writes are separate, and a failure of the
// second leaves an account with no identity. Returns s for chaining.
func (s *Service) WithTx(tx TxRunner) *Service {
	s.tx = tx
	return s
}

func randomURLSafe(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Authorize starts a browser login/bind flow and returns the IdP AuthURL.
func (s *Service) Authorize(ctx context.Context, providerName, intent string, subjectID int64, redirectURI string) (authURL, state string, err error) {
	switch intent {
	case "login":
	case "bind":
		if subjectID == 0 {
			return "", "", authkit.NewError(authkit.CodeInvalidParam, "bind needs a subject")
		}
	default:
		return "", "", authkit.NewError(authkit.CodeInvalidParam, "intent must be login or bind")
	}
	if len(s.policy.AllowedRedirectURIs) > 0 && !slices.Contains(s.policy.AllowedRedirectURIs, redirectURI) {
		return "", "", authkit.NewError(authkit.CodeInvalidParam, "redirect_uri not allowed")
	}
	p, err := s.registry.Get(providerName)
	if err != nil {
		return "", "", authkit.WrapError(authkit.CodeNotFound, "provider", err)
	}
	state, err = randomURLSafe(24)
	if err != nil {
		return "", "", err
	}
	nonce, err := randomURLSafe(16)
	if err != nil {
		return "", "", err
	}
	verifier, err := randomURLSafe(32)
	if err != nil {
		return "", "", err
	}
	payload := StatePayload{
		Provider:     providerName,
		Nonce:        nonce,
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
		Intent:       intent,
		SubjectType:  s.subject,
		SubjectID:    subjectID,
	}
	if err := s.states.Put(ctx, state, payload, s.policy.StateTTL); err != nil {
		return "", "", err
	}
	url, err := p.AuthURL(ctx, provider.AuthParams{
		State:         state,
		Nonce:         nonce,
		CodeChallenge: pkceChallenge(verifier),
		RedirectURI:   redirectURI,
	})
	return url, state, err
}

// Callback completes a browser OAuth/SSO callback.
func (s *Service) Callback(ctx context.Context, state, code string) (*Result, error) {
	st, err := s.states.Take(ctx, state)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, authkit.NewError(authkit.CodeFederatedStateInvalid, "state missing or reused")
	}
	p, err := s.registry.Get(st.Provider)
	if err != nil {
		return nil, authkit.WrapError(authkit.CodeNotFound, "provider", err)
	}
	prof, err := p.Exchange(ctx, code, provider.ExchangeParams{
		CodeVerifier: st.CodeVerifier,
		Nonce:        st.Nonce,
		RedirectURI:  st.RedirectURI,
	})
	if err != nil {
		return nil, authkit.WrapError(authkit.CodeUnauthorized, "exchange", err)
	}
	if st.Intent == "bind" && st.SubjectID != 0 {
		return s.bindProfile(ctx, st.SubjectType, st.SubjectID, prof)
	}
	return s.resolveLogin(ctx, prof)
}

// Native verifies a native SDK credential.
func (s *Service) Native(ctx context.Context, providerName string, in provider.NativeInput) (*Result, error) {
	p, err := s.registry.Get(providerName)
	if err != nil {
		return nil, authkit.WrapError(authkit.CodeNotFound, "provider", err)
	}
	prof, err := p.VerifyNative(ctx, in)
	if err != nil {
		return nil, authkit.WrapError(authkit.CodeUnauthorized, "native", err)
	}
	return s.resolveLogin(ctx, prof)
}

// AppleNotify only checks that a server-to-server notification has a body. It
// does NOT verify the JWT or act on it: the application must verify and handle
// the event itself before relying on this call.
func (s *Service) AppleNotify(_ context.Context, payload []byte) error {
	if len(payload) == 0 {
		return authkit.NewError(authkit.CodeInvalidParam, "empty apple notify")
	}
	return nil
}

// BindConfirm completes bind-ticket confirmation after email ownership proof.
func (s *Service) BindConfirm(ctx context.Context, ticket string, subjectID int64) (*Result, error) {
	if s.binds == nil {
		return nil, authkit.NewError(authkit.CodeNotImplemented, "bind tickets disabled")
	}
	bt, err := s.binds.Take(ctx, ticket)
	if err != nil {
		return nil, err
	}
	if bt == nil {
		return nil, authkit.NewError(authkit.CodeFederatedBindRequired, "bind ticket invalid")
	}
	if bt.SubjectType != s.subject || subjectID == 0 || s.accounts == nil {
		return nil, authkit.NewError(authkit.CodeFederatedBindRequired, "bind ticket invalid")
	}
	// The ticket exists because this email matched an account. Only that account
	// may take the identity: whoever holds the ticket cannot name another one.
	acc, err := s.accounts.FindByID(ctx, s.subject, subjectID)
	if err != nil {
		return nil, err
	}
	if acc == nil || acc.ID == 0 || !strings.EqualFold(strings.TrimSpace(acc.Email), strings.TrimSpace(bt.Email)) || bt.Email == "" {
		return nil, authkit.NewError(authkit.CodeFederatedBindRequired, "bind ticket invalid")
	}
	if err := activeAccount(acc); err != nil {
		return nil, err
	}
	var prof provider.Profile
	if bt.ProfileJSON != "" {
		if err := json.Unmarshal([]byte(bt.ProfileJSON), &prof); err != nil {
			return nil, authkit.WrapError(authkit.CodeFederatedBindRequired, "bind ticket corrupt", err)
		}
	}
	if prof.Provider == "" {
		prof.Provider = bt.Provider
		prof.Subject = bt.ProviderSub
		prof.Email = bt.Email
	}
	return s.bindProfile(ctx, bt.SubjectType, subjectID, &prof)
}

// ListIdentities lists linked identities.
func (s *Service) ListIdentities(ctx context.Context, subjectID int64) ([]*Identity, error) {
	return s.identities.ListBySubject(ctx, s.subject, subjectID)
}

// Unbind removes one of subjectID's identities; optionally blocks unbinding the
// last method. An identityID that does not belong to subjectID (or to this
// service's subject type) is reported as CodeNotFound and nothing is deleted.
func (s *Service) Unbind(ctx context.Context, subjectID, identityID int64, hasPassword bool) error {
	if s.policy.BlockLastMethodUnbind {
		n, err := s.identities.CountLoginMethods(ctx, s.subject, subjectID)
		if err != nil {
			return err
		}
		methods := n
		if hasPassword {
			methods++
		}
		if methods <= 1 {
			return authkit.NewError(authkit.CodeFederatedLastMethod, "cannot unbind last login method")
		}
	}
	n, err := s.identities.Delete(ctx, s.subject, subjectID, identityID)
	if err != nil {
		return err
	}
	if n == 0 {
		return authkit.NewError(authkit.CodeNotFound, "identity not found")
	}
	return nil
}

// activeAccount refuses a disabled or deleted account, so a linked identity
// cannot sign in to one the operator has switched off.
func activeAccount(acc *authkit.Account) error {
	if acc.Deleted {
		return authkit.NewError(authkit.CodeUserNotFound, "account deleted")
	}
	if acc.Disabled {
		return authkit.NewError(authkit.CodeUserDisabled, "account disabled")
	}
	return nil
}

// signInAs checks the account behind a linked identity before returning it.
func (s *Service) signInAs(ctx context.Context, subjectType string, subjectID int64, prof *provider.Profile) (*Result, error) {
	if s.accounts != nil {
		acc, err := s.accounts.FindByID(ctx, subjectType, subjectID)
		if err != nil {
			return nil, err
		}
		if acc == nil || acc.ID == 0 {
			return nil, authkit.NewError(authkit.CodeUserNotFound, "account missing")
		}
		if err := activeAccount(acc); err != nil {
			return nil, err
		}
	}
	return &Result{SubjectType: subjectType, SubjectID: subjectID, Profile: prof}, nil
}

func (s *Service) resolveLogin(ctx context.Context, prof *provider.Profile) (*Result, error) {
	if prof == nil || prof.Subject == "" {
		return nil, authkit.NewError(authkit.CodeUnauthorized, "empty profile")
	}
	family := prof.ProviderFamily
	if family == "" {
		family = prof.Provider
	}
	existing, err := s.identities.GetByProviderSub(ctx, s.subject, prof.Provider, prof.Subject)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return s.signInAs(ctx, existing.SubjectType, existing.SubjectID, prof)
	}
	if prof.LinkKey != "" {
		existing, err := s.identities.GetByLinkKey(ctx, s.subject, family, prof.LinkKey)
		if err != nil {
			return nil, err
		}
		if existing != nil {
			res, err := s.signInAs(ctx, existing.SubjectType, existing.SubjectID, prof)
			if err != nil {
				return nil, err
			}
			if _, err := s.linkIdentity(ctx, existing.SubjectType, existing.SubjectID, prof); err != nil && !errors.Is(err, ErrIdentityExists) {
				return nil, err
			}
			return res, nil
		}
	}
	// Trust only emails the IdP has verified: an unverified email cannot match an existing account.
	if prof.Email != "" && prof.EmailVerified && s.accounts != nil {
		acc, err := s.accounts.FindByIdentifier(ctx, s.subject, strings.ToLower(prof.Email))
		if err != nil {
			return nil, err
		}
		if acc != nil && acc.ID != 0 {
			ticket, err := s.issueBindTicket(ctx, prof)
			if err != nil {
				return nil, err
			}
			return &Result{BindTicket: ticket, Profile: prof}, nil
		}
	}
	switch s.policy.Provision {
	case authkit.ProvisionIdentityOnly:
		return nil, authkit.NewError(authkit.CodeUserNotFound, "no account for identity")
	case authkit.ProvisionPendingJIT:
		return nil, authkit.NewError(authkit.CodeForbidden, "jit pending approval")
	default: // auto_register
		if s.accounts == nil {
			return nil, authkit.NewError(authkit.CodeInternal, "account store missing")
		}
		var id int64
		create := func(ctx context.Context) error {
			var err error
			if id, err = s.accounts.CreateFromProfile(ctx, s.subject, profileMap(prof)); err != nil {
				return err
			}
			_, err = s.linkIdentity(ctx, s.subject, id, prof)
			return err
		}
		if s.tx != nil {
			err = s.tx.InTx(ctx, create)
		} else {
			err = create(ctx)
		}
		if errors.Is(err, ErrIdentityExists) {
			// A concurrent first login won the unique key. Our account was rolled
			// back (with WithTx); sign in as the winner instead.
			winner, gerr := s.identities.GetByProviderSub(ctx, s.subject, prof.Provider, prof.Subject)
			if gerr != nil {
				return nil, gerr
			}
			if winner == nil {
				return nil, err
			}
			return s.signInAs(ctx, winner.SubjectType, winner.SubjectID, prof)
		}
		if err != nil {
			return nil, err
		}
		return &Result{SubjectType: s.subject, SubjectID: id, IsNew: true, Profile: prof}, nil
	}
}

func (s *Service) bindProfile(ctx context.Context, subjectType string, subjectID int64, prof *provider.Profile) (*Result, error) {
	if _, err := s.linkIdentity(ctx, subjectType, subjectID, prof); err != nil {
		return nil, err
	}
	return &Result{SubjectType: subjectType, SubjectID: subjectID, Profile: prof}, nil
}

func (s *Service) linkIdentity(ctx context.Context, subjectType string, subjectID int64, prof *provider.Profile) (int64, error) {
	family := prof.ProviderFamily
	if family == "" {
		family = prof.Provider
	}
	var link *string
	if prof.LinkKey != "" {
		lk := prof.LinkKey
		link = &lk
	}
	return s.identities.Create(ctx, &Identity{
		SubjectType:    subjectType,
		SubjectID:      subjectID,
		Provider:       prof.Provider,
		ProviderFamily: family,
		ProviderSub:    prof.Subject,
		LinkKey:        link,
		Nickname:       prof.Nickname,
		Avatar:         prof.Avatar,
	})
}

func (s *Service) issueBindTicket(ctx context.Context, prof *provider.Profile) (string, error) {
	if s.binds == nil {
		return "", authkit.NewError(authkit.CodeFederatedBindRequired, "bind required")
	}
	b, _ := json.Marshal(prof)
	ticketBytes := make([]byte, 16)
	_, _ = rand.Read(ticketBytes)
	ticket := hex.EncodeToString(ticketBytes)
	err := s.binds.Put(ctx, ticket, BindTicket{
		Provider:    prof.Provider,
		ProviderSub: prof.Subject,
		Email:       prof.Email,
		ProfileJSON: string(b),
		SubjectType: s.subject,
	}, s.policy.StateTTL)
	return ticket, err
}

func profileMap(p *provider.Profile) map[string]any {
	email := p.Email
	if !p.EmailVerified {
		email = "" // an unverified email is not written to a new account, which prevents claiming someone else's email
	}
	return map[string]any{
		"provider": p.Provider,
		"subject":  p.Subject,
		"email":    email,
		"nickname": p.Nickname,
		"avatar":   p.Avatar,
		"link_key": p.LinkKey,
	}
}
