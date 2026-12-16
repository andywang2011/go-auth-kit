---
name: go-auth-kit-dev
description: >-
  Modify, extend, or fix the go-auth-kit library (token, password, lockout,
  mfa, refresh, session, federated, stores). Use when the user asks to change
  go-auth-kit itself or an auth defect traces back to it. Not for demo-* business code that merely uses it.
---

# Working on the go-auth-kit library

[CLAUDE.md](../../../CLAUDE.md) is the single source of truth; the
contributor rules are in [CONTRIBUTING.md](../../../CONTRIBUTING.md).

## Hard rules

- The root module must not import gorm, gin or go-app-kit (`arch_test.go`).
- Weakening a security semantic — lockout, replay protection, token rotation, nonce handling — is a vulnerability. Keys never reach a log or an error.
- Record a behaviour change in the CHANGELOG and ask the maintainer to tag; do not touch the application side's `go.mod`.

## Procedure

1. Read `doc.go` and `go doc ./<subpackage>`.
2. Implement, with tests against memstore, miniredis and sqlite.
3. Keep `doc.go`, `example_test.go` and `CHANGELOG.md` in step.
4. Run `go build ./... && go test -race ./...`, then the same inside `store/gormstore`.
