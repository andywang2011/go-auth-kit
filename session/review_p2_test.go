package session_test

import (
	"context"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/session"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

// B45: AccessTokenBytes is bytes of entropy, and member sessions that cannot be
// indexed (so could not be revoked) are not issued.
func TestB45_TokenLengthAndIndexFailure(t *testing.T) {
	p := authkit.MemberPolicy().Session
	p.AccessTokenBytes = 32
	svc := session.New(memstore.NewKV(), p, nil, nil)
	tok, err := svc.Issue(context.Background(), session.Data{SubjectType: "member", SubjectID: 1})
	if err != nil || len(tok) != 64 {
		t.Fatalf("len=%d err=%v", len(tok), err)
	}
	if authkit.MemberPolicy().Session.IndexFailureMode != authkit.IndexFail {
		t.Fatal("member policy still issues unrevokable sessions")
	}
}
