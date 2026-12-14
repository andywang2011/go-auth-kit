# go-auth-kit

Authentication domain kit: password policy, lockout, captcha, sessions, MFA, request signing (`reqsign`), one-time federated-login state, and JWT (`token`).

[![Go Reference](https://pkg.go.dev/badge/github.com/andywang2011/go-auth-kit.svg)](https://pkg.go.dev/github.com/andywang2011/go-auth-kit)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Install

```bash
go get github.com/andywang2011/go-auth-kit@latest
```

## Quick start

```go
package main

import (
	"context"
	"fmt"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/lockout"
	"github.com/andywang2011/go-auth-kit/password"
	"github.com/andywang2011/go-auth-kit/session"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

func main() {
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
}
```

## Examples

Each capability is its own package and takes the matching section of one
`authkit.Policy` (`AdminPolicy` / `MemberPolicy` are presets; call
`Policy.Validate` once at startup). Storage is injected through ports:
`authkit.KV` (`store/redisstore`, `store/memstore`), `refresh.Store` and the
`mfa` stores (`store/gormstore`, `store/memstore`). Account tables, identity
linking and identity-provider calls stay in the application (go-oidc covers the
provider side). See `example_test.go` and the package docs.

Modules:

- Root module `github.com/andywang2011/go-auth-kit`: no GORM, gin or go-app-kit in its dependency graph.
- `store/gormstore` (`github.com/andywang2011/go-auth-kit/store/gormstore`): the GORM implementation of the stores and the append-only `migrations/*.sql`. Import it only if you persist with GORM.
- `store/redisstore` (`github.com/andywang2011/go-auth-kit/store/redisstore`): `authkit.KV` over go-redis/v9 (Redis >= 6.2).
- `store/memstore` (root module): in-memory stores for tests and single-process tools.

## License

[MIT](LICENSE)
