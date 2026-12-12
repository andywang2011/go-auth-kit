# go-auth-kit

Authentication domain kit: password policy, lockout, captcha, sessions, MFA, request signing, federated login orchestration, and JWT (`token`).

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
	"fmt"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

func main() {
	kv := memstore.NewKV()
	kit, err := authkit.New(authkit.Deps{KV: kv}, authkit.MemberPolicy())
	if err != nil {
		panic(err)
	}
	fmt.Println(kit.Policy.Subject)
}
```

## Federated login: two things the caller owns

- **Email matching needs `Profile.EmailVerified`.** An existing account is offered for binding only when the provider says
  the email is verified; an unverified email is not written to a new account. In `go-oidc/provider`: generic OIDC
  (including Google and Microsoft) passes the `email_verified` claim through, Apple does too but forces `false` for private
  relay addresses, GitHub takes it from the emails API, Facebook is always `false`, WeChat / WeCom / Weibo / X and the mini
  programs return no email.
- **`TxRunner` is optional** (`Service.WithTx`). Without it, creating an account and linking the identity are separate
  writes; pass one if your stores can share a transaction.

## Examples

See package docs and `example_test.go`.

## Modules

- Root module `github.com/andywang2011/go-auth-kit`: no GORM, gin or go-app-kit in its dependency graph.
- `store/gormstore` (`github.com/andywang2011/go-auth-kit/store/gormstore`): the GORM implementation of the stores and the append-only `migrations/*.sql`. Import it only if you persist with GORM.

## License

[MIT](LICENSE)
