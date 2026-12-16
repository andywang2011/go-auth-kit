# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.2] - 2026-12-16

### Documentation

- Added runnable `Example*` coverage for signing-key rotation (`VerifyKeys` keeps tokens issued under the previous `kid` valid, and dropping it refuses them again), for revocation making logout real, and for `reqsign`'s `CanonicalV2` / `SignV2`, whose exact byte layout a client in another language has to reproduce.
- Added `examples/login`, a standalone program covering a scenario the README cannot show in one snippet. It is a separate module with a `replace` onto this checkout, and CI builds and vets it, so it cannot go stale.
- `README.md` carries the standard badge row (pkg.go.dev, the `test` workflow, the licence), so the published repository states its build and licence status up front.
- The `Examples` section now states where runnable examples are, rather than asking the reader to go looking in the test files.
- The AI agent-context files (`CLAUDE.md` / `AGENTS.md`, `.claude/skills/*/SKILL.md`, `.cursor/rules/*.mdc`) are now in English, so a consumer's coding agent can read the architecture rules it is expected to follow. `scripts/check_no_han.py` no longer exempts them, and now also covers `.mdc` and `.sql`, so this cannot regress.
- The two SQL migration column comments are now English only (`refresh token family id`, `password history`); they were mixed-language and surface in the consumer's database schema.
- Agent-context files (`CLAUDE.md` / `AGENTS.md`, `.claude/skills/*/SKILL.md`, `.cursor/rules/*.mdc`) no longer link to monorepo files that are not published with this repository; those references are now plain text. The `.cursor/rules` glob matches this repository's own files instead of a path that only exists in the monorepo.
- Added the missing English godoc on `Error.Error` and `Error.Unwrap`, so every exported identifier in this module is documented on pkg.go.dev.

## [0.6.1] - 2026-12-15

Requires go-crypto v0.6.1. Store modules: `store/gormstore/v0.3.1`, `store/redisstore/v0.1.1` (released right after, requiring go-auth-kit v0.6.1).

### Changed

- `github.com/golang-jwt/jwt/v5` v5.3.1 → v5.4.0; `golang.org/x/crypto` v0.58.0 → v0.61.0 (clears GO-2026-5932 from the module graph; the vulnerable code was not reachable). `store/redisstore`: `redis/go-redis/v9` v9.24.1 (tests: `miniredis` v2.41.0). `store/gormstore`: indirect `x/crypto` v0.61.0 (tests: `go-sqlite3` v1.14.55).
- `token` package doc no longer refers to the removed `go-jwt` module.

## [0.6.0] - 2026-12-14

### Changed (breaking)

- `websign` renamed to `reqsign` (it verifies signed requests from any client, not only web): `CodeWebSign*` → `CodeRequestSign*` (`request_sign_invalid` / `request_sign_replay`), `Policy.WebSign` → `Policy.RequestSign` (its `Enabled` → `Disabled`), `WebSignRedis*` → `KVError*`, nonce keys `websign:nonce:` → `reqsign:nonce:`. `LockoutPolicy.RedisDegrade` → `OnKVError`, `RedisDegrade*` → `KVDegrade*` (the store need not be Redis).
- `federated` trimmed to the one-time login state it is used for: `StatePayload` / `KVStateStore` and `BindTicket` / `KVBindTicketStore`. Removed `Service` (Authorize / Callback / Native / BindConfirm / Unbind), `IdentityStore`, `Identity`, `MemIdentity`, `ProviderRegistry`, `TxRunner`, `authkit.Account` / `AccountStore`, `FederatedPolicy.Provision` / `BlockLastMethodUnbind` / `AllowedRedirectURIs`, `ProvisionMode`, and the codes `user_not_found`, `user_disabled`, `federated_*`. No application used the orchestration; account and identity tables belong to the application. The root module no longer depends on go-oidc, go-httplib or go-logging.
- `store/redisstore` is its own module (`github.com/andywang2011/go-auth-kit/store/redisstore`, tag `store/redisstore/vX.Y.Z`): the root module no longer depends on go-redis. Import path unchanged; add the module to go.mod.
- Removed the `authkit.Kit` facade (`Kit`, `New`, `MustNew`, `Deps`): nothing read it and its defaults never reached a service. Build each capability package from its `Policy` section; call `Policy.Validate` at startup. The port interfaces stay.
- Store dependency direction fixed: `refresh` and `mfa` no longer import `store/memstore` (so production binaries no longer link the test store; `arch_test` now forbids it). `refresh.NewMemStore`, `mfa.NewMemTotp`, `mfa.NewMemRecovery` and the `memstore.*Row` mirror types are gone: use `memstore.NewStore().Refresh()` and `.MFA()`.
- `gormstore.MFAStore` implements `mfa.TotpStore` and `mfa.RecoveryStore` (methods renamed to `GetBySubject`, `Upsert`, `CreateMany`, `Consume`, `InvalidateBySubject`), so apps need no adapter.
- `mfa`: a nil `RecoveryStore` switches recovery codes off (`Enable` returns none). Before, the only way was an adapter that dropped writes, and `Enable` then returned codes that were never stored.
- `websign.Config.Enabled` is replaced by `Disabled`: the zero Config now verifies instead of accepting every request.
- Default KV key prefixes are neutral: `authkit:` (services), `authkit:admin:` / `authkit:member:` (presets) instead of `pro:admin:` / `pro:web:`. Existing sessions and counters under the old prefix are not seen; set `KeyPrefix` explicitly to keep them.
- `session.RefreshCookie` defaults are `refresh_token` and `/` (were `admin_refresh` and `/api/admin/auth`).
- `authkit.Account` loses `PasswordSalt` and `RolesEmpty` (unused demo leftovers).
- `token.Claims.GetString` no longer converts numbers: `sub: 123` is not subject `"123"`.
- `token.Config` rejects RS256 keys under 2048 bits and ES256 keys that are not P-256.
- `mfa`: recovery codes are 80 bits (were 40) and ignore case and `-`; `Verify` only trusts an enabled enrolment (a secret from an abandoned `Setup` no longer opens a login); `Enable` counts against the attempt budget and needs a recovery store.
- `federated.BindConfirm` only binds to the account whose email matches the ticket, and refuses disabled or deleted accounts. `Authorize` rejects an unknown intent and `bind` without a subject.
- `federated` sign-in paths refuse a disabled, deleted or missing account when an `AccountStore` is set.
- `refresh.Service.Refresh` rejects a token of another subject type when `newSession.SubjectType` is set.
- `authkit.New` runs the new `Policy.Validate`: unknown mode strings and negative durations are errors. Presets now enable `CheckBreached`.

### Security

- `token.Config`, `websign.Config`, `authkit.Account` never print secrets, hashes or contact data (`String`, `GoString`, `LogValue`).
- `token`: 8 KiB token cap, typed errors (`ErrExpired`, `ErrRevoked`, ...), `Sign` can no longer be handed an `exp` beyond its ttl, memory revocation store is bounded and never keeps a revocation forever.
- `lockout`: identifiers are lower-cased and trimmed (case rotation no longer resets the budget); long ones are hashed.
- `mfa.Enable` fails closed when invalidating the previous recovery codes fails (before, the old codes could stay valid next to the new ones).
- `mfa`: TOTP compared in constant time; tickets and `federated` state/bind tickets are validated before they become KV keys.
- `refresh`: the access session is minted before the old token is revoked (a failure no longer logs the user out); reuse-handling failures are logged; token length capped; nil session service is an error, not a panic.
- `password`: `Service.DummyVerify` for unknown accounts; over-long candidates are not hashed.
- `federated.FederatedPolicy.AllowedRedirectURIs`; `AppleNotify` documented as not verifying anything.
- `redisstore`: counter keys that lost their TTL get one back; empty `Del`/`ZRem`/non-positive `Expire` are no-ops instead of Redis errors.
- `memstore.KV` sweeps expired keys.

### Added

- `mfa.Service.Disable` (wipes the secret and recovery codes) and `RegenerateRecovery`, so apps stop re-implementing them.
- `SessionPolicy.AbsoluteTimeout` and `session.Data.IssuedAt`: `Touch` can no longer keep an access session alive forever (presets: admin 12h, member 30d).
- `authkit.DefaultKeyPrefix`, `AdminKeyPrefix`, `MemberKeyPrefix`; `Policy.Validate`.
- `gormstore`: every store joins the transaction in the context; `RefreshStore.DeleteExpired` and `EventStore.DeleteBefore` for retention.

## [0.5.1] - 2026-12-13

### Changed

- Policy doc comments no longer reference a removed document. No behaviour change.

## [0.5.0] - 2026-12-12

### Changed (breaking)

- Removed the exported `entity` package. It held GORM/JSON-tagged table structs, which tied the public API to one persistence layout. Domain types now live beside the ports that use them and carry no persistence tags: `refresh.Token` (was `entity.RefreshToken`), `mfa.TOTP` (`entity.MFATOTP`; `Enabled` is now a `bool`), `mfa.RecoveryCode`, `federated.Identity`.
- `store/gormstore` keeps its GORM row types in `internal/model` and maps them to the domain types; its public methods now take and return the domain types. Applications that used `entity.*` as GORM models must define their own models.
- Dropped `entity.Verification`, `entity.LoginEvent`, the `AuthRefreshTokenCol*` column constants and the Login* result/reason constants. Nothing in the kit used them; audit events are `authkit.LoginEvent` delivered through `authkit.EventSink`.
- `memstore.Store` no longer has identity, login-event or verification tables; its rows are `memstore.RefreshRow`, `TOTPRow` and `RecoveryRow`. `refresh.NewMemStore`, `mfa.NewMemTotp` and `mfa.NewMemRecovery` are unchanged for callers.

### Added

- `gormstore.EventStore` (`NewEventStore(db)`): an `authkit.EventSink` that writes `auth_login_event`.
- `gormstore/migrations.FS`: the SQL migrations as an `embed.FS`.

### Fixed

- `lockout.Service.FailCount` returns an error for a non-numeric counter instead of treating it as zero failures (fail closed).

## [0.4.0] - 2026-12-12

### Changed (BREAKING)

- `store/gormstore` is now its own module (`github.com/andywang2011/go-auth-kit/store/gormstore`); the import path is unchanged. The root `go.mod` no longer requires `gorm.io/gorm` or `gorm.io/driver/sqlite`. Add the gormstore module to your `go.mod` (`go get github.com/andywang2011/go-auth-kit/store/gormstore@<tag>`) if you use it.
- `migrations/` moved to `store/gormstore/migrations/` (SQL files only; copy them into your own goose pipeline as before).

### Removed

- `CODE_OF_CONDUCT.md` and `CONTRIBUTING.md`.

### Added

- `CLAUDE.md` / `AGENTS.md`, a dev skill and Cursor rule, `.gitleaks.toml`.
- CI matrix over the root and `store/gormstore`.

### Changed

- `go` directive raised to 1.27.5; a test that carried a review id was renamed.

### Changed (BREAKING)

- `password.Service.Verify` and `ValidateChange` no longer take a `legacySalt` argument: go-crypto dropped the `sha256(password+salt)` legacy format. argon2id and bcrypt hashes still verify; bcrypt matches set `NeedsUpgrade`. Requires the go-crypto release that contains this change.

## [0.3.0] - 2026-12-11

### Changed (breaking)

- `AccessTokenBytes` is now bytes of entropy: access tokens are `2n` hex characters, as refresh tokens already were (P2 B45).
- A session that cannot be indexed is not issued: `MemberPolicy` and the default are `IndexFail`. Without the index "revoke all sessions" would miss it (P2 B45).
- Removed policy fields nothing read: `Password.RequireComplexity`, `Password.HistoryN`, `Lockout.Window`, `Session.MaxDevices`, `Session.ReloadProfileOnRefresh`, `MFA.ApplyToFederatedLogin`, `Federated.ApplyMFA` (P2 B41).

### Fixed

- Refresh family locks are released when idle instead of accumulating (P2 B97).

### Added

- S-094: `AdminPolicy().Password.MinLen` is 12 (was 8).
- S-008: `mfa.Service.Enable` returns `CodeForbidden` while `TOTPEnabled` is false; verification of existing bindings is unaffected.
- S-019: `token.Config.KeyID` writes the `kid` header and `token.Config.VerifyKeys` keeps previous keys valid during a rotation.
- S-033: `lockout.Service.ReserveAttempt` atomically takes one of `MaxFails` attempts before a credential is compared; `Attempt.Release` gives it back, `Clear` frees all.

### Removed

- S-022: **breaking** — `session.LegacyStore`, `session.WithLegacy` and `session.Data.Legacy` are removed. Only hashed session keys are read.

### Changed

- **Breaking (S-018):** `federated.KVStateStore.Take` and `KVBindTicketStore.Take` consume with `GetDel`, so a state or bind ticket is handed out once. A KV without `GetDel` gets `federated.ErrAtomicKVRequired` (`redisstore.KV` and `memstore.KV` have it). `BindConfirm` returns store errors as they are instead of "bind ticket invalid".
- **Breaking (S-019):** `token.Client` no longer issues or accepts tokens that never expire. `Sign` with `ttl <= 0` returns `token.ErrInvalidTTL` (even when the claims already carry `exp`), and `Parse` rejects tokens without `exp`. Previously issued tokens without `exp` stop working.

- **Behaviour change (S-019):** when `Config.RevocationStore` is set, `Sign` always adds a `jti` and `Parse` rejects tokens without one, whatever `IncludeJTI` says. `Revoke` on an expired token now ignores only `exp`; issuer, audience and `nbf` are still checked.

- **Behaviour change (S-087):** `refresh.Service.Logout` and `LogoutSession` now read the access session with the new `session.Service.Peek` before deleting it. An access token whose session has already gone idle still identifies its subject, so the subject's refresh tokens are revoked even when the client sends only the access token (previously the idle check deleted the key, the subject was lost and logout reported success while every refresh token stayed valid). A backend error while reading the access session is now returned instead of being logged and treated as "no session".

- **Behaviour change:** `AdminPolicy().Lockout.RedisDegrade` now defaults to `fail_closed` (was `captcha_only`): when the lockout state cannot be read the admin login is refused instead of continuing on the captcha alone. `MemberPolicy()` stays `captcha_only`. To keep the old behaviour set `Lockout.RedisDegrade = RedisDegradeCaptchaOnly` explicitly.

### Added

- `session.Service.Peek(ctx, subjectType, rawToken)`: reads a stored session without the idle-timeout check and without deleting or touching it. For logout paths only; never use it to authenticate a request.

- `gormstore.TxRunner` / `NewTxRunner(db)` (implements `federated.TxRunner`) and `DBFromContext(ctx, fallback)`: run "create account + write identity" in one GORM transaction; participating stores read the transaction from ctx with `DBFromContext`.

- `federated`: the email-match branch (bind ticket for an existing account) now requires `Profile.EmailVerified`. An unverified email no longer matches an existing account and is not written to a newly auto-registered account. **Behaviour change** for providers that do not set `EmailVerified`.

- `federated.ErrIdentityExists`: `IdentityStore.Create` must return it when the `(subject_type, provider, provider_sub)` unique key is taken. Auto-register uses it to resolve concurrent first logins: the loser (its account rolled back when `WithTx` is set) re-reads and signs in as the winner's subject instead of creating a second account. `MemIdentity.Create` now enforces that uniqueness. **Breaking for `IdentityStore` implementers:** a duplicate must be reported as `ErrIdentityExists` (and the table must have the unique index) for the race to resolve; any other error is returned to the caller as before.

- `redisstore.KV.GetDel(ctx, key)`: atomic read-and-delete via Redis `GETDEL` (Redis >= 6.2); an absent key returns `(nil, nil)`. Applications' single-use ticket stores (S-018) type-assert for this method, so a Redis-backed `redisstore.KV` now satisfies it instead of being refused with `ErrAtomicKVRequired`.

- `federated.TxRunner` and `Service.WithTx(tx)`: when set, auto-register creates the account and its identity row inside one `InTx` call, so a failed identity write rolls the new account back. Without it the two writes stay separate (previous behaviour); stores must read the transaction from the ctx handed to `fn`.

- `password.Blocklist` interface, `password.NewBlocklist(words...)` and `password.CommonPasswords()` (built-in offline list of very common passwords). `Service.WithBlocklist(b)` injects a custom list (applies even when `Policy.CheckBreached` is false and replaces the built-in list).
- `Service.ValidateChange(ctx, newPw, currentEncoded, legacySalt)`: `ValidateNew` plus rejection of a new password equal to the current one (verified against the stored hash; fails closed when the hash cannot be verified).

- `refresh.Service.LogoutSession(ctx, subjectType, accessToken, rawRefresh)`: logs out by access and/or refresh token. When the access session is missing, expired by idle timeout or already deleted, the subject is resolved from the refresh token (rows of another subject type are ignored) and all of the subject's refresh tokens are revoked.

### Security

- Refresh tokens carry all `RefreshTokenBytes` of entropy: they are now `2n` hex characters instead of being cut to `n` (ADV-003).
- **Breaking:** `mfa.Cipher.Encrypt` / `Decrypt` take an `aad` string, and `mfa.Service` binds each TOTP secret to `subject_type` + `subject_id` (SEC-009). Secrets stored before this change no longer decrypt. Needs the `go-crypto` release that adds `field.Context`.
- `federated.Service` no longer turns a store error into "no such user" (S-104). `resolveLogin` returns the error from `GetByProviderSub`, `GetByLinkKey` and `AccountStore.FindByIdentifier` instead of falling through to auto-register, which used to create a second account for an already-linked user whenever the lookup timed out (or skip the email-collision bind ticket). A failed `linkIdentity` in the link-key merge branch is now returned too, rather than reporting a successful login for an identity that was not linked.
- `federated.Service.Unbind` now only deletes an identity that belongs to the given subject (S-034). The delete is scoped by `subject_type + subject_id + id`; an `identityID` of another subject, of another subject type or an unknown id returns `CodeNotFound` and removes nothing (previously any caller could unbind a victim by primary key, and the last-login-method check was counted against the caller's own subject). **Breaking for `IdentityStore` implementers:** `Delete(ctx, id)` is now `Delete(ctx, subjectType string, subjectID, id int64) (int64, error)` and must return the number of rows removed (0 when nothing matched). `MemIdentity` is updated.
- `websign.Verifier` v2 now verifies the signature before claiming the nonce (S-020). A request with a forged or wrong signature no longer writes a nonce key, so an unauthenticated caller who only knows the public app key can neither fill the nonce store nor burn a nonce that a genuine client is about to use (which previously made the genuine request fail with `websign_replay`). Only a verified request reaches the nonce store. Observable change: with `OnRedisError=deny`, a request that is both badly signed and hits a nonce-store outage now returns `CodeWebSignInvalid` instead of `CodeWebSignReplay`.
- MFA ticket `Consume` no longer reports "nothing" as success (S-018). `KVTicketStore.Consume` returns the new `mfa.ErrTicketGone` (code `mfa_invalid`) for an unknown, expired or already-consumed ticket and for every loser of a concurrent race, instead of `(nil, nil)`; only the caller that wins the atomic `SetNX` claim gets the payload, and an unknown ticket no longer writes a used-marker. `Service.VerifyTicket` now fails with `ErrTicketGone` when `Consume` returns an empty or mismatched payload after a successful code check (verify_first), so a lost race can no longer sign the caller in. Custom `TicketStore` implementations must return an error, not `(nil, nil)`, for a missing ticket.
- `mfa.Service.Verify` brute-force limit is now atomic (S-017): every call claims an attempt with one `IncrWithTTL` and is rejected with `CodeAccountLocked` before the code is checked once the returned count exceeds the limit (parallel guesses can no longer slip past a stale `GET`). A successful verification resets the counter. The limit and window come from the new `MFAPolicy.MaxAttempts` (default 10) and `MFAPolicy.AttemptWindow` (default 15m). A nil KV now fails closed with `CodeBusy` for every code, including wrong codes that previously returned `CodeMFAInvalid` with no counting.
- `lockout.Service.IsLocked` now honours `LockoutPolicy.RedisDegrade` (S-014): with `fail_closed` a KV error returns `locked=true` together with the error; with `captcha_only` it returns `locked=false` with the error and the caller must require a captcha before checking credentials. `RequiresCaptcha` drops its identical degrade branches (KV errors still return `true, err`). `RecordFailure` no longer writes the account+IP counter: it was never read and could never lock before the account counter. `LockoutPolicy.ByIP` is kept for compatibility but has no effect; `Clear` still removes keys left by older versions.
- `password.Service.ValidateNew` (and therefore `Hash`) now rejects passwords on the common-password list with `CodePasswordWeak` when `PasswordPolicy.CheckBreached` is true or a `Blocklist` was injected. Default policies keep `CheckBreached=false`, so existing callers are unaffected until they opt in.
- `refresh.Service.Logout` no longer reports success when the subject cannot be determined because the access-session lookup failed (backend error) or the access delete failed; absent/idle-expired sessions are still treated as already logged out. `session.Service.Delete` now returns the `Del` error (the index entry is kept so a retry can find the token).
- `session.Service.RevokeAll` now returns the first `Del` / index-removal error instead of always returning nil (every token is still attempted; the index entry of a token that failed to delete is kept so a retry can find it). Callers that previously ignored the result must now check it before reporting a disable/delete/password change as successful.

## [0.2.1] - 2026-11-30


### Added

- `token` subpackage: JWT sign/parse (HS256 default, RS256, ES256), `MinSecretBytes`,
  `WithLeeway` via `Config.Leeway`, optional `jti` + `RevocationStore`, claims map API
  (no `*jwt.Token` leak). Preferred replacement for deprecated `go-jwt`.

### Changed

- `refresh.Service` uses per-family `sync.Map` locks instead of a global mutex, reducing
  cross-family Refresh contention while keeping `RevokeIfActive` RowsAffected as the race source of truth.

### Security

- `websign.ValidateConfig` forbids `OnRedisError=allow` and `AllowLegacy` outside `development` (fail-closed replay protection).
- MFA TOTP verify fails closed when `kv == nil` (replay protection requires KV; no silent skip).

## [0.2.0] - 2026-11-29

### Changed

- Admin session policy now fails closed on session index write errors.
- Session writes now update the subject index before storing the token payload, and roll back the index when the token write fails.
- Session payloads now retain `family_id`, member logout revokes only the current refresh family by default, and `LogoutAll` explicitly revokes every device.
- Session indexes now use the `session_zidx` key name, with an opt-in one-access-TTL legacy read/delete window for old raw-token keys.
- MFA now enforces per-ticket failure limits, rejects same-step TOTP replay, and consumes tickets atomically.

## [0.1.0] - 2026-11-29

### Added

- Skeleton: Policy presets (Admin/Member), Code/Error, Deps, Kit facade
- `entity/` for auth_* tables (including `family_id` on refresh_token)
- `store/memstore` KV (TTL/NX/ZSET/IncrWithTTL) and table store
- Architecture test: core packages must not import gorm/redis/gin
- `password` (pwhash + expire/upgrade), `lockout` (atomic IncrWithTTL), `captcha` gate
- `session` (sha256 keys, ZSET index, idle timeout, cookie attrs), `refresh` (family reuse detection)
- `mfa` (TOTP field-encrypted secrets, recovery hashes, verify_first tickets)
- `websign` v2 HMAC + nonce + legacy gate
- `store/gormstore`, `store/redisstore`, append-only `migrations/`
- `federated` orchestration (Authorize/Callback/Native/BindConfirm/Unbind)

