// Package authkit is the authentication domain kit: password policy, lockout,
// captcha gates, sessions, refresh rotation, MFA, request signing, and
// federated-login orchestration.
//
// Design constraints:
//   - There is no central object: each capability package (password, lockout,
//     session, refresh, mfa, websign, federated, token) is constructed on its
//     own from its section of a Policy and the ports it needs. Call
//     Policy.Validate once at startup. No viper, no env reads, no singletons.
//   - Ports: KV (lockout, session, MFA counters and tickets, websign nonces,
//     federated state), AccountStore (federated), refresh.Store, mfa stores,
//     federated.IdentityStore. store/memstore, store/redisstore and the
//     store/gormstore module implement them; core packages never import a store.
//   - Errors use stable string Code values; applications map Code → errcode.
//   - Storage is behind narrow interfaces; gorm and go-redis appear only under
//     store/gormstore and store/redisstore.
//   - Does not import gin, go-app-kit, or any demo-* package.
//   - Federated subpackage may depend on go-oidc/provider; core does not.
//
// Subpackages: password, lockout, captcha, session, refresh, mfa, websign,
// federated, token (JWT), store/*.
package authkit
