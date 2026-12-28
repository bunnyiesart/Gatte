package sqlite

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/resource"
	"github.com/bunnyiesart/Gatte/internal/store"
)

func newDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if err := Migrate(db); err != nil {
		t.Fatalf("Migrate is not idempotent: %v", err)
	}
	return db
}

var t0 = time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)

// TestWriteUsage_RoundTrip: a written set reads back as a map, a backend
// absent from the next write loses its row, and Forget removes one.
func TestWriteUsage_RoundTrip(t *testing.T) {
	s := New(newDB(t))
	ctx := context.Background()

	got, err := s.Usage(ctx)
	if err != nil || len(got) != 0 {
		t.Fatalf("Usage on an empty table = %v, %v", got, err)
	}

	set := []resource.Usage{
		{Backend: "casemgmt", Measured: true, CPUPercent: 12.5, MemUsedBytes: 100 << 20, MemLimitBytes: 512 << 20,
			ImageBytes: 80 << 20, RWBytes: 4 << 20, ObservedAt: t0},
		{Backend: "logsearch", Measured: false, Note: resource.NotRunningNote},
	}
	if err := s.WriteUsage(ctx, set); err != nil {
		t.Fatalf("WriteUsage: %v", err)
	}
	got, err = s.Usage(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("Usage = %+v, %v; want two rows", got, err)
	}
	cm := got["casemgmt"]
	if !cm.Measured || cm.CPUPercent != 12.5 || cm.MemUsedBytes != 100<<20 || cm.MemLimitBytes != 512<<20 ||
		cm.ImageBytes != 80<<20 || cm.RWBytes != 4<<20 || cm.DiskTotalBytes() != 84<<20 {
		t.Errorf("casemgmt round-trip = %+v", cm)
	}
	if !cm.ObservedAt.Equal(t0) {
		t.Errorf("observed_at = %v, want %v", cm.ObservedAt, t0)
	}
	if ls := got["logsearch"]; ls.Measured || ls.Note != resource.NotRunningNote {
		t.Errorf("logsearch = %+v, want placeholder with NotRunningNote", ls)
	}

	// A backend absent from the next write loses its row.
	if err := s.WriteUsage(ctx, set[:1]); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Usage(ctx)
	if _, ok := got["logsearch"]; ok || len(got) != 1 {
		t.Errorf("after a narrower write: %+v, want only casemgmt", got)
	}

	// Forget removes the remaining row.
	if err := s.Forget(ctx, "casemgmt"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Usage(ctx); len(got) != 0 {
		t.Errorf("after Forget: %+v, want empty", got)
	}
}

// TestWriteUsage_SurvivesARestart: the row is in the file, not a process, so
// a second handle on the same database reads it.
func TestWriteUsage_SurvivesARestart(t *testing.T) {
	path := t.TempDir() + "/gatte.db"
	open := func() *sql.DB {
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := Migrate(db); err != nil {
			t.Fatal(err)
		}
		return db
	}
	db := open()
	if err := New(db).WriteUsage(context.Background(), []resource.Usage{
		{Backend: "casemgmt", Measured: true, CPUPercent: 40, MemUsedBytes: 1 << 20, ObservedAt: t0},
	}); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db = open()
	defer db.Close()
	got, err := New(db).Usage(context.Background())
	if err != nil || len(got) != 1 || !got["casemgmt"].Measured || got["casemgmt"].CPUPercent != 40 {
		t.Fatalf("after reopening: %+v, %v", got, err)
	}
}
