package sqlite

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/holds"
	"github.com/bunnyiesart/Gatte/internal/store"
)

func openMigrated(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return db
}

func sampleHold() *holds.Hold {
	return &holds.Hold{
		ID:       "hold-1",
		Subject:  "sub-ana",
		Tool:     "edr.isolate_host",
		Upstream: "edr",
		ArgsHash: "4e2f1a0b",
		Created:  time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
		Deadline: time.Date(2026, 12, 14, 12, 5, 0, 0, time.UTC),
	}
}

func TestStore_InsertListSetStateDelete(t *testing.T) {
	db := openMigrated(t)
	s := New(db)
	ctx := context.Background()

	if err := s.Insert(ctx, sampleHold()); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	views, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(views) != 1 || views[0].ID != "hold-1" || views[0].ArgsHash != "4e2f1a0b" {
		t.Fatalf("List = %+v, want the one inserted hold", views)
	}
	if !views[0].Deadline.Equal(sampleHold().Deadline) {
		t.Errorf("deadline round-trip = %s, want %s", views[0].Deadline, sampleHold().Deadline)
	}

	if err := s.SetState(ctx, "hold-1", holds.StateDenied); err != nil {
		t.Fatalf("SetState: %v", err)
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM pending_holds WHERE id = ?`, "hold-1").Scan(&state); err != nil {
		t.Fatalf("read state: %v", err)
	}
	if state != holds.StateDenied {
		t.Errorf("state = %q, want %q", state, holds.StateDenied)
	}

	if err := s.Delete(ctx, "hold-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if views, _ := s.List(ctx); len(views) != 0 {
		t.Fatalf("List after delete = %+v, want empty", views)
	}
}

// List shows only still-pending holds: a decided row lingers in the table
// (SetState, not Delete) until the next boot's ClearStale, but it is no longer
// in the queue (design/adr/0066).
func TestStore_ListShowsOnlyPending(t *testing.T) {
	db := openMigrated(t)
	s := New(db)
	ctx := context.Background()
	pending := sampleHold()
	decided := sampleHold()
	decided.ID = "hold-2"
	for _, h := range []*holds.Hold{pending, decided} {
		if err := s.Insert(ctx, h); err != nil {
			t.Fatalf("Insert %s: %v", h.ID, err)
		}
	}
	if err := s.SetState(ctx, "hold-2", holds.StateExpired); err != nil {
		t.Fatalf("SetState: %v", err)
	}
	views, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(views) != 1 || views[0].ID != "hold-1" {
		t.Fatalf("List = %+v, want only the still-pending hold-1", views)
	}
	// The decided row is still in the table, just out of the queue.
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM pending_holds`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("row count = %d, want the decided row still present until ClearStale", n)
	}
}

// ClearStale empties the table: a row left by a dead process can never be
// resolved, so serve starts from empty.
func TestClearStale_EmptiesTheTable(t *testing.T) {
	db := openMigrated(t)
	s := New(db)
	if err := s.Insert(context.Background(), sampleHold()); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if err := ClearStale(db); err != nil {
		t.Fatalf("ClearStale: %v", err)
	}
	if views, _ := s.List(context.Background()); len(views) != 0 {
		t.Fatalf("rows survived ClearStale: %+v", views)
	}
}

// The mirror never holds the plaintext arguments -- only their hash
// (ADR-0066 Decisão 4). This pins the table's columns so a later edit
// cannot add a body column without this test noticing.
func TestStore_KeepsNoPlaintextArguments(t *testing.T) {
	db := openMigrated(t)
	rows, err := db.Query(`SELECT name FROM pragma_table_info('pending_holds')`)
	if err != nil {
		t.Fatalf("read columns: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(name, "arg") && name != "args_hash" {
			t.Errorf("pending_holds has an argument column %q besides args_hash", name)
		}
		if name == "args" || name == "body" || name == "payload" {
			t.Errorf("pending_holds has a plaintext column %q", name)
		}
	}
}
