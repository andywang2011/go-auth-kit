// Package authkit is the authentication domain kit: password policy, lockout,
// captcha gates, sessions, refresh rotation, MFA, request signing, and the
// one-time state of federated (OAuth/OIDC/SSO) login.
//
// Design constraints:
//   - There is no central object: each capability package (password, lockout,
//     session, refresh, mfa, reqsign, federated, token) is constructed on its
//     own from its section of a Policy and the ports it needs. Call
//     Policy.Validate once at startup. No viper, no env reads, no singletons.
//   - Ports: KV (lockout, session, MFA counters and tickets, reqsign nonces,
//     federated state), refresh.Store, mfa stores. store/memstore and the
//     store/redisstore and store/gormstore modules implement them; capability
//     packages never import a store.
//   - Errors use stable string Code values; applications map Code → errcode.
//   - Storage is behind narrow interfaces; gorm and go-redis appear only under
//     store/gormstore and store/redisstore.
//   - Does not import gin, go-app-kit, or any demo-* package.
//   - Account lookup, identity linking and provider calls are the
//     application's (or go-oidc's); this module never touches account tables.
//
// Subpackages: password, lockout, captcha, session, refresh, mfa, reqsign,
// federated, token (JWT), store/*.
package authkit
