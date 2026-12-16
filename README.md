# go-auth-kit

Authentication domain kit: password policy, lockout, captcha, sessions, MFA, request signing (`reqsign`), one-time federated-login state, and JWT (`token`).

[![Go Reference](https://pkg.go.dev/badge/github.com/andywang2011/go-auth-kit.svg)](https://pkg.go.dev/github.com/andywang2011/go-auth-kit)
[![test](https://github.com/andywang2011/go-auth-kit/actions/workflows/test.yml/badge.svg)](https://github.com/andywang2011/go-auth-kit/actions/workflows/test.yml)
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

Each directory under [`examples/`](examples) is a standalone program:

| Example | What it shows |
|---|---|
| [`login/`](examples/login) | a password login wired in the required order: lockout gating, constant-time dummy verify for an unknown account, then a JWT |

```bash
cd examples && go run ./login
```

`example_test.go` additionally carries the compiled examples that render on pkg.go.dev.

## License

[MIT](LICENSE)
