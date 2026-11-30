// Package migrations embeds the ordered PostgreSQL forward schema migrations
// so both the standalone gateway binary and the embedded Go SDK can initialize
// PostgreSQL schemas regardless of the caller's working directory.
package migrations

import "embed"

// UpFS contains all ordered *.up.sql PostgreSQL schema migrations.
//
//go:embed *.up.sql
var UpFS embed.FS
