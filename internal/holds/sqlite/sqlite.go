// Package sqlite is the SQLite adapter for the per-call hold registry,
// internal/holds. It is the only place SQL for pending holds lives, per the
// ports & adapters split the rest of the project keeps.
//
// # This table is operational state, not evidence
//
// pending_holds mirrors the in-memory registry so an operator can read the
// queue offline; the durable record of what happened to a held call is the
// Audit Trail, not this table (ADR-0066 Decisão 4/5). A row carries only a
// hash of the arguments, never the plaintext body: an acts-tool's
// arguments carry IOCs and case data, and the trail already keeps no body.
//
// Because a pending hold is only live while the Dispatch goroutine that
// created it is blocked on it, a row left behind by a dead process can
// never be resolved. ClearStale deletes all rows at startup, so the daemon
// starts with an empty live registry and an empty table that agree.
package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/bunnyiesart/Gatte/internal/holds"
)

// timeLayout is the on-disk representation of a hold's timestamps:
// RFC3339 with nanosecond precision, the same layout the audit trail and
// the quota counters use, so an operator reading the file by hand sees one
// date format.
const timeLayout = time.RFC3339Nano

// Migrate creates the pending_holds table if it does not already exist. It
// is idempotent and safe to call on every startup, and must be registered
// in the composition root's migration set beside the others -- a component
// whose table is missing fails at its first query, on the production host,
// rather than at startup.
//
// When a column is eventually added it goes in an ALTER list below --
// appended, never reordered, with a DEFAULT and a "duplicate column name"
// treated as success -- in the shape the audit and registry adapters use.
func Migrate(db *sql.DB) error {
	const stmt = `
CREATE TABLE IF NOT EXISTS pending_holds (
	id         TEXT PRIMARY KEY,
	analyst    TEXT NOT NULL,
	tool       TEXT NOT NULL,
	upstream   TEXT NOT NULL,
	args_hash  TEXT NOT NULL,
	created_at TEXT NOT NULL,
	deadline   TEXT NOT NULL,
	state      TEXT NOT NULL
);
`
	if _, err := db.Exec(stmt); err != nil {
		return fmt.Errorf("holds/sqlite: migrate: %w", err)
	}
	return nil
}

// ClearStale empties the table. Called once at serve start: every row is a
// hold whose waiting goroutine died with the previous process and can
// never be resolved, so keeping it would show an operator a queue entry
// that no Approve or Deny could ever clear.
func ClearStale(db *sql.DB) error {
	if _, err := db.Exec(`DELETE FROM pending_holds`); err != nil {
		return fmt.Errorf("holds/sqlite: clear stale: %w", err)
	}
	return nil
}

// Store is the SQLite-backed implementation of holds.Store.
type Store struct {
	db *sql.DB
}

var _ holds.Store = (*Store)(nil)

// New returns a Store over db. db must already have been migrated with
// Migrate.
func New(db *sql.DB) *Store {
	return &Store{db: db}
}

// Insert records a newly created pending hold in the pending state.
func (s *Store) Insert(ctx context.Context, h *holds.Hold) error {
	const stmt = `
INSERT INTO pending_holds (id, analyst, tool, upstream, args_hash, created_at, deadline, state)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, stmt,
		h.ID, h.Subject, h.Tool, h.Upstream, h.ArgsHash,
		h.Created.UTC().Format(timeLayout), h.Deadline.UTC().Format(timeLayout), holds.StatePending,
	); err != nil {
		return fmt.Errorf("holds/sqlite: insert %q: %w", h.ID, err)
	}
	return nil
}

// SetState marks a hold resolved.
func (s *Store) SetState(ctx context.Context, id, state string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE pending_holds SET state = ? WHERE id = ?`, state, id); err != nil {
		return fmt.Errorf("holds/sqlite: set state %q=%q: %w", id, state, err)
	}
	return nil
}

// Delete removes a hold's row.
func (s *Store) Delete(ctx context.Context, id string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM pending_holds WHERE id = ?`, id); err != nil {
		return fmt.Errorf("holds/sqlite: delete %q: %w", id, err)
	}
	return nil
}

// List is every still-pending row, newest deadline last, for an offline
// `hold list`. It is not on the holds.Store port the gateway holds -- only
// the operator read path uses it.
//
// The mirror keeps a decided hold's row (SetState, not Delete) until the
// next boot's ClearStale, so the queue filters on state = pending here: a
// denied or expired row is no longer in the queue, even though it lingers
// in the table.
func (s *Store) List(ctx context.Context) ([]holds.View, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, analyst, tool, upstream, args_hash, created_at, deadline FROM pending_holds WHERE state = ? ORDER BY deadline`,
		holds.StatePending)
	if err != nil {
		return nil, fmt.Errorf("holds/sqlite: list: %w", err)
	}
	defer rows.Close()
	var out []holds.View
	for rows.Next() {
		var v holds.View
		var created, deadline string
		if err := rows.Scan(&v.ID, &v.Subject, &v.Tool, &v.Upstream, &v.ArgsHash, &created, &deadline); err != nil {
			return nil, fmt.Errorf("holds/sqlite: list scan: %w", err)
		}
		if v.Created, err = time.Parse(timeLayout, created); err != nil {
			return nil, fmt.Errorf("holds/sqlite: list parse created %q: %w", created, err)
		}
		if v.Deadline, err = time.Parse(timeLayout, deadline); err != nil {
			return nil, fmt.Errorf("holds/sqlite: list parse deadline %q: %w", deadline, err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("holds/sqlite: list: %w", err)
	}
	return out, nil
}
