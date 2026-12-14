package federated_test

import (
	"context"
	"errors"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/federated"
	"github.com/andywang2011/go-auth-kit/store/memstore"
	"github.com/andywang2011/go-oidc/provider"
)

type stubProvider struct {
	name string
	prof *provider.Profile
}

func (s stubProvider) Name() string { return s.name }
func (s stubProvider) AuthURL(context.Context, provider.AuthParams) (string, error) {
	return "https://idp.example/auth", nil
}
func (s stubProvider) Exchange(_ context.Context, code string, _ provider.ExchangeParams) (*provider.Profile, error) {
	if code == "" {
		return nil, errors.New("empty code")
	}
	return s.prof, nil
}
func (s stubProvider) VerifyNative(context.Context, provider.NativeInput) (*provider.Profile, error) {
	return s.prof, nil
}

type stubRegistry struct{ p provider.Provider }

func (r stubRegistry) Get(name string) (provider.Provider, error) {
	if r.p == nil || r.p.Name() != name {
		return nil, provider.ErrProviderNotFound
	}
	return r.p, nil
}

type memAccounts struct {
	byID    map[int64]*authkit.Account
	byIdent map[string]*authkit.Account
	next    int64
}

func newAccounts() *memAccounts {
	return &memAccounts{byID: map[int64]*authkit.Account{}, byIdent: map[string]*authkit.Account{}, next: 1}
}

func (m *memAccounts) FindByIdentifier(_ context.Context, _, identifier string) (*authkit.Account, error) {
	return m.byIdent[identifier], nil
}
func (m *memAccounts) FindByID(_ context.Context, _ string, id int64) (*authkit.Account, error) {
	if a, ok := m.byID[id]; ok {
		return a, nil
	}
	return &authkit.Account{ID: id}, nil // tests that seed identities only: an active account
}
func (m *memAccounts) UpdatePassword(_ context.Context, _ string, _ int64, _ string, _ *time.Time) error {
	return nil
}
func (m *memAccounts) CreateFromProfile(_ context.Context, subject string, p map[string]any) (int64, error) {
	id := m.next
	m.next++
	email, _ := p["email"].(string)
	acc := &authkit.Account{ID: id, Subject: subject, Email: email}
	m.byID[id] = acc
	if email != "" {
		m.byIdent[email] = acc
	}
	return id, nil
}

func newSvc(t *testing.T, prof *provider.Profile, accounts *memAccounts) *federated.Service {
	t.Helper()
	kv := memstore.NewKV()
	p := authkit.MemberPolicy().Federated
	reg := stubRegistry{p: stubProvider{name: "google", prof: prof}}
	return federated.New(p, authkit.SubjectMember, reg,
		&federated.KVStateStore{KV: kv, Prefix: "authkit:member:"},
		&federated.KVBindTicketStore{KV: kv, Prefix: "authkit:member:"},
		federated.NewMemIdentity(),
		accounts,
	)
}

func TestFirstLoginAutoRegister(t *testing.T) {
	accounts := newAccounts()
	svc := newSvc(t, &provider.Profile{Provider: "google", Subject: "sub1", Email: "a@x.com", Nickname: "A"}, accounts)
	ctx := context.Background()
	url, state, err := svc.Authorize(ctx, "google", "login", 0, "https://app/cb")
	if err != nil || url == "" || state == "" {
		t.Fatalf("%s %s %v", url, state, err)
	}
	res, err := svc.Callback(ctx, state, "code")
	if err != nil || res == nil || !res.IsNew || res.SubjectID == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	// second login same provider_sub
	_, state, err = svc.Authorize(ctx, "google", "login", 0, "https://app/cb")
	if err != nil {
		t.Fatal(err)
	}
	res2, err := svc.Callback(ctx, state, "code")
	if err != nil || res2.IsNew || res2.SubjectID != res.SubjectID {
		t.Fatalf("%+v %v", res2, err)
	}
}

func TestEmailCollisionBindRequired(t *testing.T) {
	accounts := newAccounts()
	accounts.byIdent["a@x.com"] = &authkit.Account{ID: 99, Email: "a@x.com"}
	accounts.byID[99] = accounts.byIdent["a@x.com"]
	svc := newSvc(t, &provider.Profile{Provider: "google", Subject: "sub2", Email: "a@x.com", EmailVerified: true}, accounts)
	ctx := context.Background()
	_, state, err := svc.Authorize(ctx, "google", "login", 0, "https://app/cb")
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Callback(ctx, state, "code")
	if err != nil || res.BindTicket == "" {
		t.Fatalf("want bind ticket: %+v %v", res, err)
	}
	res2, err := svc.BindConfirm(ctx, res.BindTicket, 99)
	if err != nil || res2.SubjectID != 99 {
		t.Fatalf("%+v %v", res2, err)
	}
}

func TestUnbindLastMethodBlocked(t *testing.T) {
	accounts := newAccounts()
	svc := newSvc(t, &provider.Profile{Provider: "google", Subject: "sub3"}, accounts)
	ctx := context.Background()
	_, state, _ := svc.Authorize(ctx, "google", "login", 0, "https://app/cb")
	res, err := svc.Callback(ctx, state, "code")
	if err != nil {
		t.Fatal(err)
	}
	list, _ := svc.ListIdentities(ctx, res.SubjectID)
	if len(list) != 1 {
		t.Fatal(list)
	}
	err = svc.Unbind(ctx, res.SubjectID, list[0].ID, false)
	if authkit.CodeOf(err) != authkit.CodeFederatedLastMethod {
		t.Fatalf("want last method block: %v", err)
	}
}

func TestStateReplay(t *testing.T) {
	accounts := newAccounts()
	svc := newSvc(t, &provider.Profile{Provider: "google", Subject: "sub4"}, accounts)
	ctx := context.Background()
	_, state, _ := svc.Authorize(ctx, "google", "login", 0, "https://app/cb")
	if _, err := svc.Callback(ctx, state, "code"); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Callback(ctx, state, "code")
	if authkit.CodeOf(err) != authkit.CodeFederatedStateInvalid {
		t.Fatalf("replay: %v", err)
	}
}

func TestNativeAndAppleNotify(t *testing.T) {
	accounts := newAccounts()
	svc := newSvc(t, &provider.Profile{Provider: "google", Subject: "sub5"}, accounts)
	res, err := svc.Native(context.Background(), "google", provider.NativeInput{IDToken: "x"})
	if err != nil || res.SubjectID == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if err := svc.AppleNotify(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := svc.AppleNotify(context.Background(), nil); authkit.CodeOf(err) != authkit.CodeInvalidParam {
		t.Fatal(err)
	}
}

func TestLinkKeyMerge(t *testing.T) {
	accounts := newAccounts()
	kv := memstore.NewKV()
	p := authkit.MemberPolicy().Federated
	ids := federated.NewMemIdentity()
	prof1 := &provider.Profile{Provider: "wechat", ProviderFamily: "wechat", Subject: "oa1", LinkKey: "union-1"}
	reg := stubRegistry{p: stubProvider{name: "wechat", prof: prof1}}
	svc := federated.New(p, authkit.SubjectMember, reg,
		&federated.KVStateStore{KV: kv}, &federated.KVBindTicketStore{KV: kv}, ids, accounts)
	ctx := context.Background()
	_, state, _ := svc.Authorize(ctx, "wechat", "login", 0, "https://app/cb")
	res, err := svc.Callback(ctx, state, "code")
	if err != nil {
		t.Fatal(err)
	}
	// second provider same link key
	prof2 := &provider.Profile{Provider: "wechat_mp", ProviderFamily: "wechat", Subject: "mp1", LinkKey: "union-1"}
	reg2 := stubRegistry{p: stubProvider{name: "wechat_mp", prof: prof2}}
	svc2 := federated.New(p, authkit.SubjectMember, reg2,
		&federated.KVStateStore{KV: kv}, &federated.KVBindTicketStore{KV: kv}, ids, accounts)
	_, state, _ = svc2.Authorize(ctx, "wechat_mp", "login", 0, "https://app/cb")
	res2, err := svc2.Callback(ctx, state, "code")
	if err != nil || res2.SubjectID != res.SubjectID {
		t.Fatalf("link merge: %+v %+v %v", res, res2, err)
	}
}

// T1-1-followup S-104: email matching trusts only IdP-verified emails; an unverified email cannot trigger a binding ticket,
// nor be written as the new account's email (otherwise someone else's email could be claimed).
func TestUnverifiedEmailDoesNotMatchExistingAccount(t *testing.T) {
	accounts := newAccounts()
	accounts.byIdent["a@x.com"] = &authkit.Account{ID: 99, Email: "a@x.com"}
	svc := newSvc(t, &provider.Profile{Provider: "google", Subject: "sub-unv", Email: "a@x.com", EmailVerified: false}, accounts)
	ctx := context.Background()
	_, state, err := svc.Authorize(ctx, "google", "login", 0, "https://app/cb")
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Callback(ctx, state, "code")
	if err != nil {
		t.Fatal(err)
	}
	if res.BindTicket != "" {
		t.Fatal("unverified email must not produce a bind ticket for the existing account")
	}
	if !res.IsNew || res.SubjectID == 99 {
		t.Fatalf("unverified email must provision a separate account, got %+v", res)
	}
	if got := accounts.byID[res.SubjectID].Email; got != "" {
		t.Fatalf("new account must not claim the unverified email, got %q", got)
	}
}

func TestBindConfirmRejectsOtherAccountAndDisabled(t *testing.T) {
	accounts := newAccounts()
	accounts.byIdent["a@x.com"] = &authkit.Account{ID: 99, Email: "a@x.com"}
	accounts.byID[99] = accounts.byIdent["a@x.com"]
	accounts.byID[7] = &authkit.Account{ID: 7, Email: "other@x.com"}
	svc := newSvc(t, &provider.Profile{Provider: "google", Subject: "sub3", Email: "a@x.com", EmailVerified: true}, accounts)
	ctx := context.Background()
	_, state, _ := svc.Authorize(ctx, "google", "login", 0, "https://app/cb")
	res, err := svc.Callback(ctx, state, "code")
	if err != nil || res.BindTicket == "" {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := svc.BindConfirm(ctx, res.BindTicket, 7); authkit.CodeOf(err) != authkit.CodeFederatedBindRequired {
		t.Fatalf("a ticket must not bind to an account with another email: %v", err)
	}
	// the failed attempt consumed the ticket; a fresh one for a disabled account
	accounts.byID[99].Disabled = true
	_, state, _ = svc.Authorize(ctx, "google", "login", 0, "https://app/cb")
	res, _ = svc.Callback(ctx, state, "code")
	if _, err := svc.BindConfirm(ctx, res.BindTicket, 99); authkit.CodeOf(err) != authkit.CodeUserDisabled {
		t.Fatalf("disabled account: %v", err)
	}
}

func TestAuthorizeValidatesIntentAndRedirect(t *testing.T) {
	pol := authkit.MemberPolicy().Federated
	pol.AllowedRedirectURIs = []string{"https://app/cb"}
	reg := stubRegistry{p: stubProvider{name: "google", prof: &provider.Profile{Provider: "google", Subject: "s"}}}
	svc := federated.New(pol, authkit.SubjectMember, reg, &federated.KVStateStore{KV: memstore.NewKV()}, nil, federated.NewMemIdentity(), newAccounts())
	ctx := context.Background()
	if _, _, err := svc.Authorize(ctx, "google", "bind", 0, "https://app/cb"); err == nil {
		t.Fatal("bind without a subject must fail")
	}
	if _, _, err := svc.Authorize(ctx, "google", "nope", 1, "https://app/cb"); err == nil {
		t.Fatal("unknown intent must fail")
	}
	if _, _, err := svc.Authorize(ctx, "google", "login", 0, "https://evil/cb"); err == nil {
		t.Fatal("redirect outside the allowlist must fail")
	}
	if _, _, err := svc.Authorize(ctx, "google", "login", 0, "https://app/cb"); err != nil {
		t.Fatal(err)
	}
}
