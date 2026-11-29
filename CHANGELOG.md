# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

