package federated_test

import (
	"context"
	"errors"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/entity"
	"github.com/andywang2011/go-auth-kit/federated"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

func newUnbindSvc(ids federated.IdentityStore) *federated.Service {
	kv := memstore.NewKV()
	return federated.New(authkit.MemberPolicy().Federated, authkit.SubjectMember, stubRegistry{},
		&federated.KVStateStore{KV: kv}, &federated.KVBindTicketStore{KV: kv}, ids, newAccounts())
}

func addIdentity(t *testing.T, ids federated.IdentityStore, subjectType string, subjectID int64, sub string) int64 {
	t.Helper()
	id, err := ids.Create(context.Background(), &entity.Identity{
		SubjectType: subjectType, SubjectID: subjectID, Provider: "google", ProviderFamily: "google", ProviderSub: sub,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestUnbindCannotDeleteAnotherSubjectsIdentity(t *testing.T) {
	ctx := context.Background()
	ids := federated.NewMemIdentity()
	victimIdentity := addIdentity(t, ids, authkit.SubjectMember, 1, "victim-sub")
	addIdentity(t, ids, authkit.SubjectMember, 2, "attacker-sub-1")
	addIdentity(t, ids, authkit.SubjectMember, 2, "attacker-sub-2")
	svc := newUnbindSvc(ids)

	err := svc.Unbind(ctx, 2, victimIdentity, true)
	if authkit.CodeOf(err) != authkit.CodeNotFound {
		t.Fatalf("unbinding another subject's identity: err=%v, want CodeNotFound", err)
	}
	list, _ := ids.ListBySubject(ctx, authkit.SubjectMember, 1)
	if len(list) != 1 || list[0].ID != victimIdentity {
		t.Fatalf("victim identity was removed: %+v", list)
	}
}

func TestUnbindCannotCrossSubjectType(t *testing.T) {
	ctx := context.Background()
	ids := federated.NewMemIdentity()
	adminIdentity := addIdentity(t, ids, authkit.SubjectAdmin, 2, "admin-sub")
	addIdentity(t, ids, authkit.SubjectMember, 2, "member-sub-1")
	addIdentity(t, ids, authkit.SubjectMember, 2, "member-sub-2")
	svc := newUnbindSvc(ids)

	if err := svc.Unbind(ctx, 2, adminIdentity, true); authkit.CodeOf(err) != authkit.CodeNotFound {
		t.Fatalf("member service deleted an admin identity: err=%v, want CodeNotFound", err)
	}
	list, _ := ids.ListBySubject(ctx, authkit.SubjectAdmin, 2)
	if len(list) != 1 {
		t.Fatalf("admin identity was removed: %+v", list)
	}
}

func TestUnbindUnknownIdentityIsNotFound(t *testing.T) {
	ids := federated.NewMemIdentity()
	addIdentity(t, ids, authkit.SubjectMember, 2, "a")
	addIdentity(t, ids, authkit.SubjectMember, 2, "b")
	if err := newUnbindSvc(ids).Unbind(context.Background(), 2, 9999, true); authkit.CodeOf(err) != authkit.CodeNotFound {
		t.Fatalf("unknown identity: err=%v, want CodeNotFound", err)
	}
}

func TestUnbindOwnIdentity(t *testing.T) {
	ctx := context.Background()
	ids := federated.NewMemIdentity()
	first := addIdentity(t, ids, authkit.SubjectMember, 2, "a")
	addIdentity(t, ids, authkit.SubjectMember, 2, "b")
	svc := newUnbindSvc(ids)

	if err := svc.Unbind(ctx, 2, first, false); err != nil {
		t.Fatalf("unbind own identity: %v", err)
	}
	list, _ := ids.ListBySubject(ctx, authkit.SubjectMember, 2)
	if len(list) != 1 || list[0].ID == first {
		t.Fatalf("remaining identities: %+v", list)
	}
	if err := svc.Unbind(ctx, 2, first, true); authkit.CodeOf(err) != authkit.CodeNotFound {
		t.Fatalf("second unbind of the same identity: err=%v, want CodeNotFound", err)
	}
}

func TestMemIdentityDeleteMatchesSubjectTypeSubjectAndID(t *testing.T) {
	ctx := context.Background()
	ids := federated.NewMemIdentity()
	id := addIdentity(t, ids, authkit.SubjectMember, 7, "x")

	for _, tc := range []struct {
		name        string
		subjectType string
		subjectID   int64
	}{
		{"other subject", authkit.SubjectMember, 8},
		{"other type", authkit.SubjectAdmin, 7},
	} {
		if n, err := ids.Delete(ctx, tc.subjectType, tc.subjectID, id); n != 0 || err != nil {
			t.Fatalf("%s: n=%d err=%v, want 0,nil", tc.name, n, err)
		}
	}
	if n, err := ids.Delete(ctx, authkit.SubjectMember, 7, id); n != 1 || err != nil {
		t.Fatalf("owner delete: n=%d err=%v, want 1,nil", n, err)
	}
	if n, err := ids.Delete(ctx, authkit.SubjectMember, 7, id); n != 0 || err != nil {
		t.Fatalf("repeat delete: n=%d err=%v, want 0,nil", n, err)
	}
}

type failingDeleteStore struct {
	*federated.MemIdentity
	err error
}

func (f failingDeleteStore) Delete(context.Context, string, int64, int64) (int64, error) {
	return 0, f.err
}

func TestUnbindPropagatesStoreDeleteError(t *testing.T) {
	boom := errors.New("db down")
	ids := failingDeleteStore{MemIdentity: federated.NewMemIdentity(), err: boom}
	first := addIdentity(t, ids, authkit.SubjectMember, 2, "a")
	addIdentity(t, ids, authkit.SubjectMember, 2, "b")
	if err := newUnbindSvc(ids).Unbind(context.Background(), 2, first, true); !errors.Is(err, boom) {
		t.Fatalf("err=%v, want the store error", err)
	}
}
