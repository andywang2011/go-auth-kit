package federated_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/entity"
	"github.com/andywang2011/go-auth-kit/federated"
	"github.com/andywang2011/go-oidc/provider"
)

var errDB = errors.New("db timeout")

// faultyIdentity injects errors into selected IdentityStore calls.
type faultyIdentity struct {
	*federated.MemIdentity
	getSubErr  error
	linkKeyErr error
	createErr  error
	creates    atomic.Int64
}

func newFaultyIdentity() *faultyIdentity {
	return &faultyIdentity{MemIdentity: federated.NewMemIdentity()}
}

func (f *faultyIdentity) GetByProviderSub(ctx context.Context, st, p, sub string) (*entity.Identity, error) {
	if f.getSubErr != nil {
		return nil, f.getSubErr
	}
	return f.MemIdentity.GetByProviderSub(ctx, st, p, sub)
}

func (f *faultyIdentity) GetByLinkKey(ctx context.Context, st, family, key string) (*entity.Identity, error) {
	if f.linkKeyErr != nil {
		return nil, f.linkKeyErr
	}
	return f.MemIdentity.GetByLinkKey(ctx, st, family, key)
}

func (f *faultyIdentity) Create(ctx context.Context, row *entity.Identity) (int64, error) {
	f.creates.Add(1)
	if f.createErr != nil {
		return 0, f.createErr
	}
	return f.MemIdentity.Create(ctx, row)
}

// faultyAccounts counts account creations and can fail the identifier lookup.
type faultyAccounts struct {
	*memAccounts
	findErr error
	creates atomic.Int64
}

func newFaultyAccounts() *faultyAccounts { return &faultyAccounts{memAccounts: newAccounts()} }

func (a *faultyAccounts) FindByIdentifier(ctx context.Context, s, ident string) (*authkit.Account, error) {
	if a.findErr != nil {
		return nil, a.findErr
	}
	return a.memAccounts.FindByIdentifier(ctx, s, ident)
}

func (a *faultyAccounts) CreateFromProfile(ctx context.Context, s string, p map[string]any) (int64, error) {
	a.creates.Add(1)
	return a.memAccounts.CreateFromProfile(ctx, s, p)
}

func newResolveSvc(prof *provider.Profile, ids federated.IdentityStore, acc authkit.AccountStore) *federated.Service {
	reg := stubRegistry{p: stubProvider{name: prof.Provider, prof: prof}}
	return federated.New(authkit.MemberPolicy().Federated, authkit.SubjectMember, reg, nil, nil, ids, acc)
}

func native(svc *federated.Service, name string) (*federated.Result, error) {
	return svc.Native(context.Background(), name, provider.NativeInput{IDToken: "x"})
}

func TestResolveLoginProviderSubLookupErrorDoesNotRegister(t *testing.T) {
	ids := newFaultyIdentity()
	addIdentity(t, ids.MemIdentity, authkit.SubjectMember, 1, "sub-1")
	acc := newFaultyAccounts()
	svc := newResolveSvc(&provider.Profile{Provider: "google", Subject: "sub-1"}, ids, acc)

	ids.getSubErr = errDB
	res, err := native(svc, "google")
	if !errors.Is(err, errDB) || res != nil {
		t.Fatalf("res=%+v err=%v, want the store error and no result", res, err)
	}
	if n := acc.creates.Load(); n != 0 {
		t.Fatalf("lookup error created %d account(s), want 0", n)
	}
	if n := ids.creates.Load(); n != 0 {
		t.Fatalf("lookup error created %d identity row(s), want 0", n)
	}

	ids.getSubErr = nil
	res, err = native(svc, "google")
	if err != nil || res.SubjectID != 1 || res.IsNew {
		t.Fatalf("after recovery res=%+v err=%v, want existing subject 1", res, err)
	}
}

func TestResolveLoginLinkKeyLookupErrorDoesNotRegister(t *testing.T) {
	ids := newFaultyIdentity()
	lk := "union-1"
	if _, err := ids.MemIdentity.Create(context.Background(), &entity.Identity{
		SubjectType: authkit.SubjectMember, SubjectID: 1, Provider: "wechat", ProviderFamily: "wechat", ProviderSub: "oa1", LinkKey: &lk,
	}); err != nil {
		t.Fatal(err)
	}
	acc := newFaultyAccounts()
	svc := newResolveSvc(&provider.Profile{Provider: "wechat_mp", ProviderFamily: "wechat", Subject: "mp1", LinkKey: lk}, ids, acc)

	ids.linkKeyErr = errDB
	res, err := native(svc, "wechat_mp")
	if !errors.Is(err, errDB) || res != nil {
		t.Fatalf("res=%+v err=%v, want the store error and no result", res, err)
	}
	if acc.creates.Load() != 0 || ids.creates.Load() != 0 {
		t.Fatalf("link-key lookup error wrote data: accounts=%d identities=%d", acc.creates.Load(), ids.creates.Load())
	}
}

func TestResolveLoginLinkKeyMergeFailureIsReturned(t *testing.T) {
	ids := newFaultyIdentity()
	lk := "union-1"
	if _, err := ids.MemIdentity.Create(context.Background(), &entity.Identity{
		SubjectType: authkit.SubjectMember, SubjectID: 1, Provider: "wechat", ProviderFamily: "wechat", ProviderSub: "oa1", LinkKey: &lk,
	}); err != nil {
		t.Fatal(err)
	}
	acc := newFaultyAccounts()
	svc := newResolveSvc(&provider.Profile{Provider: "wechat_mp", ProviderFamily: "wechat", Subject: "mp1", LinkKey: lk}, ids, acc)

	ids.createErr = errDB
	res, err := native(svc, "wechat_mp")
	if !errors.Is(err, errDB) || res != nil {
		t.Fatalf("res=%+v err=%v, want the link error and no result", res, err)
	}
}

func TestResolveLoginEmailLookupErrorDoesNotRegister(t *testing.T) {
	ids := newFaultyIdentity()
	acc := newFaultyAccounts()
	acc.byIdent["a@x.com"] = &authkit.Account{ID: 99, Email: "a@x.com"}
	svc := newResolveSvc(&provider.Profile{Provider: "google", Subject: "sub-9", Email: "a@x.com", EmailVerified: true}, ids, acc)

	acc.findErr = errDB
	res, err := native(svc, "google")
	if !errors.Is(err, errDB) || res != nil {
		t.Fatalf("res=%+v err=%v, want the store error and no result", res, err)
	}
	if acc.creates.Load() != 0 || ids.creates.Load() != 0 {
		t.Fatalf("email lookup error wrote data: accounts=%d identities=%d", acc.creates.Load(), ids.creates.Load())
	}
}

// fakeTx snapshots the in-memory account table and restores it when fn fails,
// the way a database transaction would roll back.
type fakeTx struct {
	acc   *faultyAccounts
	calls int
}

func (f *fakeTx) InTx(ctx context.Context, fn func(ctx context.Context) error) error {
	f.calls++
	byID := map[int64]*authkit.Account{}
	for k, v := range f.acc.byID {
		byID[k] = v
	}
	byIdent := map[string]*authkit.Account{}
	for k, v := range f.acc.byIdent {
		byIdent[k] = v
	}
	next := f.acc.next
	if err := fn(ctx); err != nil {
		f.acc.byID, f.acc.byIdent, f.acc.next = byID, byIdent, next
		return err
	}
	return nil
}

func TestAutoRegisterRunsInTransaction(t *testing.T) {
	ids := newFaultyIdentity()
	acc := newFaultyAccounts()
	tx := &fakeTx{acc: acc}
	svc := newResolveSvc(&provider.Profile{Provider: "google", Subject: "sub-new", Email: "n@x.com"}, ids, acc).WithTx(tx)

	ids.createErr = errDB
	res, err := native(svc, "google")
	if !errors.Is(err, errDB) || res != nil {
		t.Fatalf("res=%+v err=%v, want the identity error", res, err)
	}
	if len(acc.byID) != 0 {
		t.Fatalf("account survived a failed identity write: %+v", acc.byID)
	}
	if tx.calls != 1 {
		t.Fatalf("transaction runs=%d, want 1", tx.calls)
	}

	ids.createErr = nil
	res, err = native(svc, "google")
	if err != nil || !res.IsNew || res.SubjectID == 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(acc.byID) != 1 || tx.calls != 2 {
		t.Fatalf("accounts=%d tx runs=%d, want 1 and 2", len(acc.byID), tx.calls)
	}
}

func TestAutoRegisterWithoutTxStillWorks(t *testing.T) {
	acc := newFaultyAccounts()
	svc := newResolveSvc(&provider.Profile{Provider: "google", Subject: "sub-new"}, newFaultyIdentity(), acc)
	res, err := native(svc, "google")
	if err != nil || !res.IsNew || len(acc.byID) != 1 {
		t.Fatalf("res=%+v err=%v accounts=%d", res, err, len(acc.byID))
	}
}

// staleReadIdentity returns "not found" for the first GetByProviderSub, the
// way a concurrent first login whose lookup ran before the winner's commit would.
type staleReadIdentity struct {
	*faultyIdentity
	stale atomic.Bool
}

func (s *staleReadIdentity) GetByProviderSub(ctx context.Context, st, p, sub string) (*entity.Identity, error) {
	if s.stale.CompareAndSwap(true, false) {
		return nil, nil
	}
	return s.faultyIdentity.GetByProviderSub(ctx, st, p, sub)
}

// Two concurrent first logins can both miss the lookup. The loser's identity
// insert hits the (provider, provider_sub) unique key (ErrIdentityExists): it
// must roll its new account back and log in as the winner's subject.
func TestAutoRegisterDuplicateIdentityResolvesToWinner(t *testing.T) {
	ids := &staleReadIdentity{faultyIdentity: newFaultyIdentity()}
	addIdentity(t, ids.MemIdentity, authkit.SubjectMember, 500, "sub-race")
	acc := newFaultyAccounts()
	tx := &fakeTx{acc: acc}
	svc := newResolveSvc(&provider.Profile{Provider: "google", Subject: "sub-race"}, ids, acc).WithTx(tx)

	ids.stale.Store(true)
	res, err := native(svc, "google")
	if err != nil || res == nil {
		t.Fatalf("res=%+v err=%v, want the winner's subject", res, err)
	}
	if res.SubjectID != 500 || res.IsNew {
		t.Fatalf("res=%+v, want existing subject 500 and IsNew=false", res)
	}
	if len(acc.byID) != 0 {
		t.Fatalf("loser's account survived: %+v", acc.byID)
	}
	rows, _ := ids.MemIdentity.ListBySubject(context.Background(), authkit.SubjectMember, 500)
	if len(rows) != 1 {
		t.Fatalf("identity rows for subject 500 = %d, want 1", len(rows))
	}
}

// A duplicate that cannot be resolved by re-reading is still an error, never a success.
func TestAutoRegisterDuplicateWithoutWinnerIsError(t *testing.T) {
	ids := newFaultyIdentity()
	ids.createErr = federated.ErrIdentityExists
	acc := newFaultyAccounts()
	svc := newResolveSvc(&provider.Profile{Provider: "google", Subject: "sub-x"}, ids, acc)
	res, err := native(svc, "google")
	if !errors.Is(err, federated.ErrIdentityExists) || res != nil {
		t.Fatalf("res=%+v err=%v, want ErrIdentityExists", res, err)
	}
}

func TestMemIdentityEnforcesProviderSubUniqueness(t *testing.T) {
	ids := federated.NewMemIdentity()
	addIdentity(t, ids, authkit.SubjectMember, 1, "dup")
	_, err := ids.Create(context.Background(), &entity.Identity{
		SubjectType: authkit.SubjectMember, SubjectID: 2, Provider: "google", ProviderFamily: "google", ProviderSub: "dup",
	})
	if !errors.Is(err, federated.ErrIdentityExists) {
		t.Fatalf("err=%v, want ErrIdentityExists", err)
	}
}
