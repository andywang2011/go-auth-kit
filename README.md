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

## Examples

See package docs and `example_test.go`. Federated login notes are in the `federated` package documentation.

Modules:

- Root module `github.com/andywang2011/go-auth-kit`: no GORM, gin or go-app-kit in its dependency graph.
- `store/gormstore` (`github.com/andywang2011/go-auth-kit/store/gormstore`): the GORM implementation of the stores and the append-only `migrations/*.sql`. Import it only if you persist with GORM.

## License

[MIT](LICENSE)
