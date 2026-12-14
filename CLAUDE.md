# go-auth-kit AI 开发上下文

> 单一事实源（中文）。`AGENTS.md` 是指向本文件的符号链接。
> monorepo 规则见 [../AGENTS.md](../AGENTS.md)；建库/发布规范见 [../docs/GO_LIBS.md](../docs/GO_LIBS.md)；职责索引见 [../GO_MODULES.md](../GO_MODULES.md)。

## 定位

- 根 module `github.com/andywang2011/go-auth-kit`：认证领域积木（JWT token、密码策略、锁定、验证码、会话、刷新令牌、TOTP MFA、联合登录、websign），**不依赖 gorm / gin / go-app-kit**（`arch_test.go` 强制）。
- 嵌套 module `store/gormstore`（`.../go-auth-kit/store/gormstore`）：GORM 实现 + 随附 `migrations/*.sql`。只有用 MySQL/SQLite 落库的应用才引入它，根 module 因此不带 gorm / sqlite。
- 依赖 go-crypto、go-oidc（仅 federated）。消费方：demo-admin-api / demo-app-api。

## Commands

```bash
go build ./... && go test -race ./...
(cd store/gormstore && go test -race ./...)
go doc ./token
```

## 设计约束

- 领域类型（`refresh.Token`、`mfa.TOTP`/`mfa.RecoveryCode`、`federated.Identity`）不带 gorm/json tag；gorm 行类型只在 `store/gormstore/internal/model`，经映射转换；表名/列名稳定，新增列通过 `store/gormstore/migrations`（`migrations.FS` 可直接给迁移工具）追加。
- 没有中心对象：各能力包（password / lockout / session / refresh / mfa / websign / federated / token）按 `Policy` 对应小节独立构造；启动时调 `Policy.Validate`。
- 存储通过接口注入（memstore / redisstore / gormstore）；能力包**不得 import 任何 store**（`arch_test.go` 强制），store 反向实现接口。库不读 env、无 Fatal、无单例。
- 安全默认：零值配置必须是安全的（如 `websign.Config{}` 会验签；关闭用 `Disabled`）。
- 密码、令牌、TOTP 密钥不进日志与错误信息。

## 改库规则

- 校验语义、表列、store 接口与领域类型变更 = 破坏性 → CHANGELOG + major；行为变更 → CHANGELOG + 提醒人打 tag。
- 根 module 与 gormstore 分开打 tag（`vX.Y.Z` / `store/gormstore/vX.Y.Z`）；不碰应用侧 go.mod、不加 replace。

## 文档索引

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · example_test.go · [../docs/GO_LIBS.md](../docs/GO_LIBS.md)
