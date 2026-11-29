// Package authkit is the authentication domain kit: password policy, lockout,
// captcha gates, sessions, refresh rotation, MFA, request signing, and
// federated-login orchestration.
//
// Design constraints:
//   - Caller builds and passes Deps and Policy; no viper, no env reads, no
//     package-level singletons.
//   - Errors use stable string Code values; applications map Code → errcode.
//   - Storage is behind narrow interfaces; gorm and go-redis appear only under
//     store/gormstore and store/redisstore.
//   - Does not import gin, go-app-kit, or any demo-* package.
//   - Federated subpackage may depend on go-oidc/provider; core does not.
//
// Subpackages grow across L5–L10: password, lockout, captcha, session, refresh,
// mfa, websign, federated, store/*.
package authkit
