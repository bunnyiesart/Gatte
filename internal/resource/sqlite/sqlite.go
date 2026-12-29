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

// Migrate creates the backend_resources and backend_resource_samples tables
// if they do not exist. Idempotent, and named in the composition root's
// migration map beside the other schemas: a gateway whose tables are missing
// would read "nothing measured" (the read is fail-open at the caller) and log
// an error per write instead of failing at startup.
//
// backend_resources holds the LAST sample per backend (design/adr/0072),
// replaced wholesale each round. backend_resource_samples is the short APPEND
// history (design/adr/0073): one row per measured sample per backend, pruned
// by age and count in the write transaction, read by the console for a
// sparkline. The history is deliberately kept apart from the last-sample table
// so the "current state" read stays a single-row lookup.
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
CREATE TABLE IF NOT EXISTS backend_resource_samples (
	backend          TEXT NOT NULL,
	observed_at      INTEGER NOT NULL,
	cpu_percent      REAL NOT NULL DEFAULT 0,
	mem_used_bytes   INTEGER NOT NULL DEFAULT 0,
	mem_limit_bytes  INTEGER NOT NULL DEFAULT 0,
	rx_bytes         INTEGER NOT NULL DEFAULT 0,
	tx_bytes         INTEGER NOT NULL DEFAULT 0,
	blk_read_bytes   INTEGER NOT NULL DEFAULT 0,
	blk_write_bytes  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_backend_resource_samples_backend_observed_at
	ON backend_resource_samples (backend, observed_at);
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

// AppendHistory implements resource.StateStore. It appends this round's
// MEASURED samples to backend_resource_samples and prunes the table in the
// SAME transaction, by two ceilings together (design/adr/0073 §2): age, older
// than resource.RetentionWindow, applied across every backend; and count, more
// than resource.MaxSamplesPerBackend, applied per backend that got a row this
// round. The file's worst case is bounded by construction, not by a separate
// job that might not run.
//
// now is the latest ObservedAt among the measured samples -- the tick's clock,
// never time.Now here -- so the age cut-off tracks whatever clock the serve
// process measures with. A round with no measured sample appends nothing and
// returns nil; its stale rows age out on the next measured round, and the read
// path already bounds what it returns to the requested window.
func (s *Store) AppendHistory(ctx context.Context, usage []resource.Usage) error {
	var now time.Time
	measured := make([]resource.Usage, 0, len(usage))
	for _, u := range usage {
		if !u.Measured {
			continue
		}
		measured = append(measured, u)
		if u.ObservedAt.After(now) {
			now = u.ObservedAt
		}
	}
	if len(measured) == 0 {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return unavailable("append history", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, u := range measured {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO backend_resource_samples
	(backend, observed_at, cpu_percent, mem_used_bytes, mem_limit_bytes, rx_bytes, tx_bytes, blk_read_bytes, blk_write_bytes)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			u.Backend, u.ObservedAt.UTC().UnixNano(), u.CPUPercent,
			int64(u.MemUsedBytes), int64(u.MemLimitBytes),
			int64(u.RxBytes), int64(u.TxBytes), int64(u.BlkReadBytes), int64(u.BlkWriteBytes)); err != nil {
			return unavailable("append history: "+u.Backend, err)
		}
	}

	// Age ceiling: drop everything older than the retention window, across all
	// backends, so a backend that stopped being measured does not keep stale
	// rows forever.
	cutoff := now.Add(-resource.RetentionWindow).UTC().UnixNano()
	if _, err := tx.ExecContext(ctx, `DELETE FROM backend_resource_samples WHERE observed_at < ?`, cutoff); err != nil {
		return unavailable("append history: prune by age", err)
	}

	// Count ceiling: for each backend that grew this round, keep only the
	// newest MaxSamplesPerBackend rows. rowid breaks ties on observed_at so the
	// kept set is exact.
	for _, b := range distinctBackends(measured) {
		if _, err := tx.ExecContext(ctx, `
DELETE FROM backend_resource_samples
WHERE backend = ? AND rowid NOT IN (
	SELECT rowid FROM backend_resource_samples
	WHERE backend = ? ORDER BY observed_at DESC, rowid DESC LIMIT ?
)`, b, b, resource.MaxSamplesPerBackend); err != nil {
			return unavailable("append history: prune by count: "+b, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return unavailable("append history", err)
	}
	return nil
}

// distinctBackends is the set of backend names in usage, in first-seen order.
func distinctBackends(usage []resource.Usage) []string {
	seen := map[string]bool{}
	var out []string
	for _, u := range usage {
		if !seen[u.Backend] {
			seen[u.Backend] = true
			out = append(out, u.Backend)
		}
	}
	return out
}

// History implements resource.StateReader: backend's measured samples observed
// at or after since, oldest first, for the console's sparkline. An empty slice
// is "no sample in the window", not an error.
func (s *Store) History(ctx context.Context, backend string, since time.Time) ([]resource.Sample, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT observed_at, cpu_percent, mem_used_bytes, mem_limit_bytes, rx_bytes, tx_bytes, blk_read_bytes, blk_write_bytes
FROM backend_resource_samples
WHERE backend = ? AND observed_at >= ?
ORDER BY observed_at ASC, rowid ASC`, backend, since.UTC().UnixNano())
	if err != nil {
		return nil, unavailable("history: "+backend, err)
	}
	defer rows.Close()
	var out []resource.Sample
	for rows.Next() {
		var observed int64
		var sm resource.Sample
		var memUsed, memLimit, rx, tx, blkRead, blkWrite int64
		if err := rows.Scan(&observed, &sm.CPUPercent, &memUsed, &memLimit, &rx, &tx, &blkRead, &blkWrite); err != nil {
			return nil, unavailable("history: scan "+backend, err)
		}
		sm.ObservedAt = time.Unix(0, observed).UTC()
		sm.MemUsedBytes, sm.MemLimitBytes = uint64(memUsed), uint64(memLimit)
		sm.RxBytes, sm.TxBytes = uint64(rx), uint64(tx)
		sm.BlkReadBytes, sm.BlkWriteBytes = uint64(blkRead), uint64(blkWrite)
		out = append(out, sm)
	}
	if err := rows.Err(); err != nil {
		return nil, unavailable("history: "+backend, err)
	}
	return out, nil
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

// Forget removes both the last-sample row and the whole sample history of
// name, for `upstream deregister` (design/adr/0073 §5): a name registered again
// inherits nothing, and no deregistered backend leaves an orphan series
// growing. It is the parity health.Store.Forget keeps.
func (s *Store) Forget(ctx context.Context, name string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return unavailable("forget "+name, err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM backend_resources WHERE backend = ?`, name); err != nil {
		return unavailable("forget "+name, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM backend_resource_samples WHERE backend = ?`, name); err != nil {
		return unavailable("forget history "+name, err)
	}
	if err := tx.Commit(); err != nil {
		return unavailable("forget "+name, err)
	}
	return nil
}
