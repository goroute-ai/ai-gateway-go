package storage

import (
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

// mapUniqueViolation converts a PostgreSQL unique-constraint violation (SQLSTATE 23505)
// into a sanitized ErrConflict error so internal SQL constraint names are never leaked.
func mapUniqueViolation(err error, what string) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("%s already exists: %w", what, ErrConflict)
	}
	return err
}
