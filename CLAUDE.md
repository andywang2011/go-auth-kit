# go-auth-kit AI 开发上下文

> 单一事实源（中文）。`AGENTS.md` 是指向本文件的符号链接。
> monorepo 规则见 [../AGENTS.md](../AGENTS.md)；建库/发布规范见 [../docs/GO_LIBS.md](../docs/GO_LIBS.md)；职责索引见 [../GO_MODULES.md](../GO_MODULES.md)。

## 定位

- 根 module `github.com/andywang2011/go-auth-kit`：认证领域积木（JWT token、密码策略、锁定、验证码、会话、刷新令牌、TOTP MFA、联合登录 state 存储、reqsign（请求签名）），**不依赖 gorm / gin / go-app-kit**（`arch_test.go` 强制）。
- 嵌套 module `store/gormstore`（GORM 实现 + `migrations/*.sql`）与 `store/redisstore`（go-redis 的 `authkit.KV`）：用到才引入，根 module 因此不带 gorm / sqlite / go-redis。
- 根 module 只依赖 go-crypto、jwt、otp（`arch_test.go` 禁止 go-oidc / go-httplib / go-logging 回流）。账号表、身份绑定、调用 IdP 属于应用（IdP 用 go-oidc）。消费方：demo-admin-api / demo-app-api。

## Commands

```bash
go build ./... && go test -race ./...
(cd store/gormstore && go test -race ./...)
(cd store/redisstore && go test -race ./...)
go doc ./token
```

## 设计约束

- 按能力分子包（password / lockout / captcha / session / refresh / mfa / reqsign / federated / token），根包只放端口（deps.go）、错误码（errors.go）、策略类型与校验（policy.go）、预设（presets.go）。
- 领域类型（`refresh.Token`、`mfa.TOTP`/`mfa.RecoveryCode`）不带 gorm/json tag；gorm 行类型只在 `store/gormstore/internal/model`，经映射转换；表名/列名稳定，新增列通过 `store/gormstore/migrations`（`migrations.FS` 可直接给迁移工具）追加。
- 没有中心对象：各能力包按 `Policy` 对应小节独立构造；启动时调 `Policy.Validate`。
- 存储通过接口注入（memstore / redisstore / gormstore）；能力包**不得 import 任何 store**（`arch_test.go` 强制），store 反向实现接口。库不读 env、无 Fatal、无单例。
- 安全默认：零值配置必须是安全的（如 `reqsign.Config{}` 会验签；关闭用 `Disabled`）。
- 密码、令牌、TOTP 密钥不进日志与错误信息。

## 改库规则

- 校验语义、表列、store 接口与领域类型变更 = 破坏性 → CHANGELOG + major；行为变更 → CHANGELOG + 提醒人打 tag。
- 三个 module 分开打 tag（`vX.Y.Z` / `store/gormstore/vX.Y.Z` / `store/redisstore/vX.Y.Z`），先打根 module，再把子 module 的 require 升到它；不碰应用侧 go.mod、不加 replace。

## 文档索引

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · example_test.go · [../docs/GO_LIBS.md](../docs/GO_LIBS.md)
