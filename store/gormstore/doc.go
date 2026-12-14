// Package gormstore implements auth table stores with GORM.
// Table and column names are stable; new columns arrive through the embedded
// migrations (migrations.FS). Every store joins the transaction a TxRunner put
// in the context (DBFromContext).
//
// Sqlite unit tests cover the default fast path via AutoMigrate. Run the same
// stores against MySQL with your own contract tests. Differences observed on a
// live MySQL 8 run:
//
//   - Schema source: sqlite AutoMigrate vs MySQL goose (incl. family_id +
//     idx_auth_refresh_token_family from migrations/auth/00005_...).
//   - RevokeIfActive / refresh rotation: MySQL InnoDB RowsAffected matches the
//     sqlite unit expectation (second revoke returns 0; concurrent refresh has
//     exactly one winner).
//   - Blind-index lookups: MySQL utf8mb4_general_ci unique keys behave the same
//     for equality lookups used by GetInfoByEmailBidx / GetInfoByPhoneBidx.
//   - Legacy family fallback: empty family_id rows still inherit strconv(id)
//     after rotation on both engines.
package gormstore
