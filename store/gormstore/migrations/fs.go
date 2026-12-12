package migrations

import "embed"

// FS holds the SQL files, so an application can feed them to its migration
// runner (for example goose) without copying them by hand.
//
//go:embed *.sql
var FS embed.FS
