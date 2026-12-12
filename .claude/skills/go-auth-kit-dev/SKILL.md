---
name: go-auth-kit-dev
description: >-
  Modify, extend, or fix the go-auth-kit library (token, password, lockout,
  mfa, refresh, session, federated, stores). Use when the user asks to change
  go-auth-kit itself or an auth defect traces back to it. Not for demo-* business code that merely uses it.
---

# go-auth-kit 库开发

事实以 [CLAUDE.md](../../../CLAUDE.md) 为单一事实源；通用规范见 [docs/GO_LIBS.md](../../../../docs/GO_LIBS.md)。

## Hard rules

- 根 module 不得 import gorm、gin、go-app-kit（`arch_test.go`）。
- 安全语义（锁定、重放、令牌轮换、nonce）弱化即漏洞；密钥不进日志/错误。
- 行为变更写 CHANGELOG 并提醒人打 tag；不碰应用侧 go.mod。

## 流程

1. 读 doc.go + `go doc ./<sub>`。
2. 实现 + 测试（memstore/miniredis/sqlite）。
3. 同步 doc.go / example_test.go / CHANGELOG.md。
4. `go build ./... && go test -race ./...`，再测 `store/gormstore`。
