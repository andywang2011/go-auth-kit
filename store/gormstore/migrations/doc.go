// Package migrations ships append-only SQL for auth tables used by go-auth-kit.
//
// Applications should copy or goose-include these files into their own
// migration pipeline (do not run them automatically from library init).
//
// Files:
//   - 00001_auth_refresh_token_family_id.sql
//   - 00002_auth_password_history.sql
//   - 00003_auth_login_event.sql
package migrations
