# go-auth-kit

Authentication domain kit: password policy, lockout, captcha, sessions, MFA, request signing, federated login orchestration, and JWT (`token`).

[![Go Reference](https://pkg.go.dev/badge/github.com/andywang2011/go-auth-kit.svg)](https://pkg.go.dev/github.com/andywang2011/go-auth-kit)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Install

```bash
go get github.com/andywang2011/go-auth-kit@v0.1.0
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

See package docs and `*_test.go` / `Example*` functions.

```bash
go test ./...
```

## License

[MIT](LICENSE)
