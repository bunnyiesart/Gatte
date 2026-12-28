// Package sqlite is the SQLite adapter for internal/resource
// (design/adr/0072): the last resource sample the serve process wrote about
// each managed backend's container, and the read the management backend (a
// separate process) makes of it. It is the only place SQL for them lives,
// and it is modelled on internal/health/sqlite.
package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/bunnyiesart/Gatte/internal/resource"
)

// timeLayout matches the other adapters', so one file has one date format.
const timeLayout = time.RFC3339Nano

// Migrate creates the backend_resources table if it does not exist.
// Idempotent, and named in the composition root's migration map beside the
// other schemas: a gateway whose table is missing would read "nothing
// measured" (the read is fail-open at the caller) and log an error per write
// instead of failing at startup.
func Migrate(db *sql.DB) error {
	const stmt = `
CREATE TABLE IF NOT EXISTS backend_resources (
	backend          TEXT PRIMARY KEY,
	measured         INTEGER NOT NULL,
	note             TEXT NOT NULL DEFAULT '',
	cpu_percent      REAL NOT NULL DEFAULT 0,
	mem_used_bytes   INTEGER NOT NULL DEFAULT 0,
	mem_limit_bytes  INTEGER NOT NULL DEFAULT 0,
	image_bytes      INTEGER NOT NULL DEFAULT 0,
	rw_bytes         INTEGER NOT NULL DEFAULT 0,
	volume_bytes     INTEGER NOT NULL DEFAULT 0,
	observed_at      TEXT NOT NULL DEFAULT ''
);
`
	if _, err := db.Exec(stmt); err != nil {
		return fmt.Errorf("resource/sqlite: migrate: %w", err)
	}
	return nil
}

// Store is the SQLite-backed implementation of both resource ports. Which
// port a caller holds decides what it can do: the serve process gets a
// StateStore, the management service a StateReader.
type Store struct {
	db *sql.DB
}

var (
	_ resource.StateStore  = (*Store)(nil)
	_ resource.StateReader = (*Store)(nil)
)

// New returns a Store over db, which must already be migrated.
func New(db *sql.DB) *Store { return &Store{db: db} }

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeLayout)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(timeLayout, s)
}

func unavailable(what string, err error) error {
	return fmt.Errorf("%w: resource/sqlite: %s: %w", resource.ErrUnavailable, what, err)
}

// WriteUsage implements resource.StateStore. It replaces the whole set in
// one transaction, exactly as health.Store.WriteState does its backends: a
// backend absent from usage loses its row, so a deregistered or no-longer-up
// backend does not linger in the console.
func (s *Store) WriteUsage(ctx context.Context, usage []resource.Usage) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return unavailable("write usage", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM backend_resources`); err != nil {
		return unavailable("write usage", err)
	}
	for _, u := range usage {
		measured := 0
		if u.Measured {
			measured = 1
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO backend_resources
	(backend, measured, note, cpu_percent, mem_used_bytes, mem_limit_bytes, image_bytes, rw_bytes, volume_bytes, observed_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			u.Backend, measured, u.Note, u.CPUPercent,
			int64(u.MemUsedBytes), int64(u.MemLimitBytes), int64(u.ImageBytes), int64(u.RWBytes), int64(u.VolumeBytes),
			formatTime(u.ObservedAt)); err != nil {
			return unavailable("write usage: "+u.Backend, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return unavailable("write usage", err)
	}
	return nil
}

// Usage implements resource.StateReader: the last written sample of every
// managed backend, keyed by backend name. An empty, non-nil map means serve
// has written nothing yet, which is not an error.
func (s *Store) Usage(ctx context.Context) (map[string]resource.Usage, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT backend, measured, note, cpu_percent, mem_used_bytes, mem_limit_bytes, image_bytes, rw_bytes, volume_bytes, observed_at
FROM backend_resources ORDER BY backend`)
	if err != nil {
		return nil, unavailable("usage", err)
	}
	defer rows.Close()
	out := map[string]resource.Usage{}
	for rows.Next() {
		var u resource.Usage
		var measured int
		var memUsed, memLimit, image, rw, volume int64
		var observed string
		if err := rows.Scan(&u.Backend, &measured, &u.Note, &u.CPUPercent,
			&memUsed, &memLimit, &image, &rw, &volume, &observed); err != nil {
			return nil, unavailable("usage: scan", err)
		}
		u.Measured = measured == 1
		u.MemUsedBytes, u.MemLimitBytes = uint64(memUsed), uint64(memLimit)
		u.ImageBytes, u.RWBytes, u.VolumeBytes = uint64(image), uint64(rw), uint64(volume)
		if u.ObservedAt, err = parseTime(observed); err != nil {
			return nil, unavailable("usage: observed_at of "+u.Backend, err)
		}
		out[u.Backend] = u
	}
	if err := rows.Err(); err != nil {
		return nil, unavailable("usage", err)
	}
	return out, nil
}

// Forget removes the resource row of name, for `upstream deregister`: a name
// registered again inherits nothing, the parity health.Store.Forget keeps.
func (s *Store) Forget(ctx context.Context, name string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM backend_resources WHERE backend = ?`, name); err != nil {
		return unavailable("forget "+name, err)
	}
	return nil
}
