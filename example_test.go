package authkit_test

import (
	"context"
	"fmt"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/lockout"
	"github.com/andywang2011/go-auth-kit/password"
	"github.com/andywang2011/go-auth-kit/session"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

// Example wires the password, lockout and session services on one KV and runs
// a login. Each service takes the matching section of one Policy.
func Example() {
	ctx := context.Background()
	policy := authkit.MemberPolicy()
	if err := policy.Validate(); err != nil {
		panic(err)
	}
	kv := memstore.NewKV() // redisstore.NewKV(redisClient) in production
	passwords := password.New(policy.Password, nil)
	locks := lockout.New(kv, policy.Lockout, policy.Captcha)
	sessions := session.New(kv, policy.Session, nil, nil)

	stored, err := passwords.Hash(ctx, "correct horse battery staple")
	if err != nil {
		panic(err)
	}

	// Login: refuse a locked account, verify, then clear the failure counter.
	if locked, err := locks.IsLocked(ctx, "login", "alice"); locked || err != nil {
		panic("locked")
	}
	res, err := passwords.Verify(ctx, "correct horse battery staple", stored)
	if err != nil || !res.OK {
		_ = locks.RecordFailure(ctx, "login", "alice", "")
		panic("bad password")
	}
	_ = locks.Clear(ctx, "login", "alice", "")

	token, err := sessions.Issue(ctx, session.Data{SubjectType: policy.Subject, SubjectID: 42})
	if err != nil {
		panic(err)
	}
	got, err := sessions.Get(ctx, policy.Subject, token)
	if err != nil {
		panic(err)
	}
	fmt.Println(got.SubjectType, got.SubjectID)
	// Output: member 42
}
