// Package db embeds the goose migrations so the binary carries its own schema.
// (Not to be confused with internal/db, which holds the sqlc-generated queries.)
package db

import "embed"

//go:embed migrations/*.sql
var FS embed.FS
