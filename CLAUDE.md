# go-auth-kit AI development context

> Single source of truth. `AGENTS.md` is a symlink to this file.
> This repository is self-contained: every rule that binds a change to it is in
> this file, in [CONTRIBUTING.md](CONTRIBUTING.md) and in [doc.go](doc.go). The
> monorepo this library is developed in holds a wider authoring standard and a
> module index, but neither is published here and nothing here depends on them.

## Scope

- Root module `github.com/andywang2011/go-auth-kit`: building blocks for the authentication domain — JWT tokens, password policy, lockout, captcha, sessions, refresh tokens, TOTP MFA, federated-login state storage, and `reqsign` (request signing). It **does not depend on gorm, gin or go-app-kit**, and `arch_test.go` enforces that.
- Nested modules `store/gormstore` (the GORM implementation plus `migrations/*.sql`) and `store/redisstore` (the go-redis `authkit.KV`): pull one in only when it is needed, which is why the root module carries no gorm, sqlite or go-redis.
- The root module depends only on go-crypto, jwt and otp; `arch_test.go` forbids go-oidc, go-httplib and go-logging from flowing back in. Account tables, identity binding and calling an IdP belong to the application (use go-oidc for the IdP). Consumers: demo-admin-api and demo-app-api.

## Commands

```bash
go build ./... && go test -race ./...
(cd store/gormstore && go test -race ./...)
(cd store/redisstore && go test -race ./...)
go doc ./token
```

## Design constraints

- Subpackages are split by capability (`password`, `lockout`, `captcha`, `session`, `refresh`, `mfa`, `reqsign`, `federated`, `token`). The root package holds only the ports (`deps.go`), the error codes (`errors.go`), the policy types and their validation (`policy.go`), and the presets (`presets.go`).
- Domain types (`refresh.Token`, `mfa.TOTP`, `mfa.RecoveryCode`) carry no gorm or json tags. GORM row types live only in `store/gormstore/internal/model` and are converted by mapping. Table and column names are stable; a new column is added through `store/gormstore/migrations`, whose `migrations.FS` can be handed straight to a migration tool.
- There is no central object: each capability package is constructed independently from its own section of `Policy`. Call `Policy.Validate` at startup.
- Storage is injected through interfaces (memstore, redisstore, gormstore). A capability package **must not import any store** — `arch_test.go` enforces this — and the stores implement the interfaces in the other direction. The library reads no environment, never calls Fatal, and has no singletons.
- Secure by default: a zero-value config must be safe. For example `reqsign.Config{}` verifies signatures; turning that off takes an explicit `Disabled`.
- Passwords, tokens and TOTP secrets never reach a log or an error message.

## Rules for changing this library

- A change to validation semantics, a table column, a store interface or a domain type is breaking → CHANGELOG plus a major version. A behaviour change → CHANGELOG, then ask the maintainer to tag.
- The three modules are tagged separately (`vX.Y.Z`, `store/gormstore/vX.Y.Z`, `store/redisstore/vX.Y.Z`). Tag the root module first, then raise the nested modules' requirement to it. Do not touch the application side's `go.mod` and do not add a `replace`.
- `examples/` is a separate module with a `replace` onto this checkout, and CI builds and vets it. A change to the API used by `examples/login` must update that program in the same commit, or CI fails. Verify with `cd examples && go vet ./... && go run ./login`.

## Document index

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · example_test.go · [CONTRIBUTING.md](CONTRIBUTING.md)
