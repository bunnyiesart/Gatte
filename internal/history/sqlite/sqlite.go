// Package sqlite is the SQLite adapter for internal/history, the only place
// history SQL lives (ports & adapters, like the rest of the project).
//
// # This table is encrypted evidence at rest
//
// Unlike pending_holds (a hash-only operational mirror) or audit_records (an
// append-only "who called what" chain), call_history deliberately RETAINS the
// plaintext bodies of calls (ADR-0070 Decisão 5). So every body is SEALED with
// the injected Encryptor BEFORE the write transaction opens, and only the gated
// operator read path (Page) opens them again. Sealing before the transaction is
// not a nicety: the whole store runs on one SQLite writer with a 5 s
// busy_timeout (internal/store.Open), and holding that writer across a slow
// seal would starve the analyst's audit write -- the exact denial ADR-0027
// warns about. Seal first, then a fast ciphertext-only INSERT and prune.
//
// The store is capped by count AND age and prunes on write, in the same
// transaction as the insert, so a reader never sees an over-cap table and the
// retained-body window is bounded (ADR-0070 Decisão 5: "podado na escrita").
package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/bunnyiesart/Gatte/internal/history"
)

// timeLayout is the on-disk representation of a row's timestamps: always UTC
// and of FIXED width (nine fractional digits, never trimmed), so SQL compares
// two of them exactly as it compares instants. The age prune does a byte-wise
// `requested_at < cutoff` in SQL; with time.RFC3339Nano (which drops trailing
// zeros) that comparison is NOT chronological -- "12:00:05.1Z" sorts before
// "12:00:05Z" as text though it is later, so a sub-second row in the cutoff's
// second would be pruned (or kept) wrongly. internal/access/sqlite hit this
// exact bug and fixed it with this same fixed-width layout; internal/audit/sqlite
// sorts in Go for the same reason.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

// defaultPage bounds a read whose Query gives no positive Limit, so a page over
// a table of bodies is never unbounded.
const defaultPage = 100

// Migrate creates the call_history table and its timestamp index if they do
// not already exist. Idempotent and safe on every startup; it must be
// registered in the composition root's migration set (openStore,
// cmd/mcp-gateway/main.go) beside the others -- a component whose table is
// missing fails at its first query on the production host, not at startup.
//
// A new column goes in an append-only ALTER list below, with a DEFAULT and a
// "duplicate column name" treated as success, in the shape the audit and
// registry adapters use.
func Migrate(db *sql.DB) error {
	const stmt = `
CREATE TABLE IF NOT EXISTS call_history (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	tool          TEXT NOT NULL,
	upstream      TEXT NOT NULL,
	subject       TEXT NOT NULL,
	args_cipher   BLOB NOT NULL,
	result_cipher BLOB NOT NULL,
	decision      TEXT NOT NULL,
	requested_at  TEXT NOT NULL,
	completed_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_call_history_requested ON call_history (requested_at);
`
	if _, err := db.Exec(stmt); err != nil {
		return fmt.Errorf("history/sqlite: migrate: %w", err)
	}
	return nil
}

// Store is the SQLite-backed history.Store and history.Reader.
type Store struct {
	db  *sql.DB
	enc history.Encryptor
	ret history.Retention
	// now is the clock the age prune compares against; a field so a test can
	// pin it. Production leaves it time.Now.
	now func() time.Time
}

var (
	_ history.Store  = (*Store)(nil)
	_ history.Reader = (*Store)(nil)
)

// New returns a Store over db (already migrated) that seals bodies with enc and
// prunes to ret. enc must be non-nil: a nil Encryptor means no usable key, and
// the fail-closed rule is that history is then not built at all (the caller
// leaves the store nil), never that bodies are written in the clear.
func New(db *sql.DB, enc history.Encryptor, ret history.Retention) *Store {
	if enc == nil {
		// The fail-closed rule is structural: without a usable key the caller
		// must leave the whole store nil, never build one that could write in
		// the clear. A nil Encryptor here is that contract broken in code, so
		// it panics at construction rather than at the first Append.
		panic("history/sqlite: New requires a non-nil Encryptor (fail closed to off, never plaintext)")
	}
	return &Store{db: db, enc: enc, ret: ret, now: time.Now}
}

// Append seals both bodies, records one row, and prunes rows beyond the
// retention caps -- the seal before any DB work, the insert and prune in one
// immediate transaction.
func (s *Store) Append(ctx context.Context, r history.Record) error {
	if err := r.Validate(); err != nil {
		return err
	}

	// Seal BOTH bodies before touching the database (see the package doc): the
	// single writer must never be held across a seal.
	argsCipher, err := s.enc.Seal(r.Arguments)
	if err != nil {
		return fmt.Errorf("history/sqlite: seal arguments: %w", err)
	}
	resultCipher, err := s.enc.Seal(r.Result)
	if err != nil {
		return fmt.Errorf("history/sqlite: seal result: %w", err)
	}

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("history/sqlite: append: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("history/sqlite: append: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			// Best effort: the connection is about to go back to the pool, and
			// an open transaction on it would poison the next caller.
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		}
	}()

	const ins = `
INSERT INTO call_history (tool, upstream, subject, args_cipher, result_cipher, decision, requested_at, completed_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := conn.ExecContext(ctx, ins,
		r.Tool, r.Upstream, r.Subject, argsCipher, resultCipher, r.Decision,
		r.Requested.UTC().Format(timeLayout), completedAt(r).UTC().Format(timeLayout),
	); err != nil {
		return fmt.Errorf("history/sqlite: append: %w", err)
	}

	// Prune on write, by count AND age, in the same transaction as the insert.
	if s.ret.MaxCount > 0 {
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM call_history WHERE id NOT IN (SELECT id FROM call_history ORDER BY id DESC LIMIT ?)`,
			s.ret.MaxCount); err != nil {
			return fmt.Errorf("history/sqlite: prune by count: %w", err)
		}
	}
	if s.ret.MaxAge > 0 {
		cutoff := s.now().UTC().Add(-s.ret.MaxAge).Format(timeLayout)
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM call_history WHERE requested_at < ?`, cutoff); err != nil {
			return fmt.Errorf("history/sqlite: prune by age: %w", err)
		}
	}

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("history/sqlite: append: commit: %w", err)
	}
	committed = true
	return nil
}

// completedAt is the row's completion time, or its request time when the call
// did not complete (so a column is never written empty).
func completedAt(r history.Record) time.Time {
	if r.Completed.IsZero() {
		return r.Requested
	}
	return r.Completed
}

// Page returns up to q.Limit rows, newest first, with every body opened
// (decrypted). It is the gated operator read path, not on the Store the gateway
// writes through. An unopenable body is a hard error, never a silently empty
// row: a row that cannot be decrypted is a key mismatch the operator must see.
func (s *Store) Page(ctx context.Context, q history.Query) ([]history.View, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = defaultPage
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, tool, upstream, subject, args_cipher, result_cipher, decision, requested_at, completed_at
		 FROM call_history ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("history/sqlite: page: %w", err)
	}
	defer rows.Close()
	var out []history.View
	for rows.Next() {
		var v history.View
		var argsC, resultC []byte
		var requested, completed string
		if err := rows.Scan(&v.ID, &v.Tool, &v.Upstream, &v.Subject, &argsC, &resultC, &v.Decision, &requested, &completed); err != nil {
			return nil, fmt.Errorf("history/sqlite: page scan: %w", err)
		}
		if v.Arguments, err = s.enc.Open(argsC); err != nil {
			return nil, fmt.Errorf("history/sqlite: open arguments (row %d): %w", v.ID, err)
		}
		if v.Result, err = s.enc.Open(resultC); err != nil {
			return nil, fmt.Errorf("history/sqlite: open result (row %d): %w", v.ID, err)
		}
		if v.Requested, err = time.Parse(timeLayout, requested); err != nil {
			return nil, fmt.Errorf("history/sqlite: parse requested (row %d): %w", v.ID, err)
		}
		if v.Completed, err = time.Parse(timeLayout, completed); err != nil {
			return nil, fmt.Errorf("history/sqlite: parse completed (row %d): %w", v.ID, err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
