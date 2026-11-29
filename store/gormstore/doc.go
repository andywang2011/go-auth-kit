// Package gormstore implements auth table stores with GORM.
// Table and column names match existing demo-* migrations.
//
// Sqlite unit tests cover the default fast path. The companion MySQL contract
// tests in demo-app-api/test/mysqlcontract focus on the real-engine differences
// that matter here: conditional Updates RowsAffected semantics, datetime / time
// zone round trips, and blind-index lookups under utf8mb4_general_ci.
package gormstore
