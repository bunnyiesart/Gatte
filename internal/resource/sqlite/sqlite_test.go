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

// TestAppendHistory_RoundTripAndGaps: measured samples become points (oldest
// first) carrying the network and block-IO counters; a placeholder is never a
// point; and Forget drops the whole series.
func TestAppendHistory_RoundTripAndGaps(t *testing.T) {
	s := New(newDB(t))
	ctx := context.Background()

	for i, cpu := range []float64{10, 20, 30} {
		at := t0.Add(time.Duration(i) * time.Minute)
		if err := s.AppendHistory(ctx, []resource.Usage{
			{Backend: "casemgmt", Measured: true, CPUPercent: cpu, MemUsedBytes: uint64(i+1) << 20, MemLimitBytes: 512 << 20,
				RxBytes: uint64(i+1) * 1000, TxBytes: uint64(i+1) * 100, BlkReadBytes: uint64(i+1) * 10, BlkWriteBytes: uint64(i+1) * 5, ObservedAt: at},
			{Backend: "logsearch", Measured: false, Note: resource.NotRunningNote, ObservedAt: at},
		}); err != nil {
			t.Fatalf("AppendHistory: %v", err)
		}
	}

	got, err := s.History(ctx, "casemgmt", t0.Add(-time.Hour))
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("History returned %d points, want 3: %+v", len(got), got)
	}
	// Oldest first.
	if got[0].CPUPercent != 10 || got[2].CPUPercent != 30 {
		t.Errorf("points not oldest-first: %v, %v", got[0].CPUPercent, got[2].CPUPercent)
	}
	last := got[2]
	if last.RxBytes != 3000 || last.TxBytes != 300 || last.BlkReadBytes != 30 || last.BlkWriteBytes != 15 {
		t.Errorf("counters did not round-trip: %+v", last)
	}
	if !last.ObservedAt.Equal(t0.Add(2 * time.Minute)) {
		t.Errorf("observed_at = %v, want %v", last.ObservedAt, t0.Add(2*time.Minute))
	}

	// A placeholder backend never produced a point.
	if ls, err := s.History(ctx, "logsearch", t0.Add(-time.Hour)); err != nil || len(ls) != 0 {
		t.Errorf("logsearch history = %+v, %v; want empty (placeholders are not points)", ls, err)
	}

	// Forget removes the series.
	if err := s.Forget(ctx, "casemgmt"); err != nil {
		t.Fatal(err)
	}
	if cm, _ := s.History(ctx, "casemgmt", t0.Add(-time.Hour)); len(cm) != 0 {
		t.Errorf("after Forget: %+v, want empty history", cm)
	}
}

// TestAppendHistory_PrunesByAge: a sample older than the retention window is
// dropped in the same write that appends a current one. now is the batch's
// latest ObservedAt, not time.Now.
func TestAppendHistory_PrunesByAge(t *testing.T) {
	s := New(newDB(t))
	ctx := context.Background()

	old := t0
	fresh := t0.Add(resource.RetentionWindow + time.Hour)
	if err := s.AppendHistory(ctx, []resource.Usage{{Backend: "x", Measured: true, CPUPercent: 1, ObservedAt: old}}); err != nil {
		t.Fatal(err)
	}
	// This write's now is `fresh`, so `old` is older than now-RetentionWindow.
	if err := s.AppendHistory(ctx, []resource.Usage{{Backend: "x", Measured: true, CPUPercent: 2, ObservedAt: fresh}}); err != nil {
		t.Fatal(err)
	}
	got, err := s.History(ctx, "x", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].CPUPercent != 2 {
		t.Fatalf("after age prune: %+v, want only the fresh sample", got)
	}
}

// TestAppendHistory_PrunesByCount: the count ceiling keeps the newest
// MaxSamplesPerBackend rows per backend. Exercised in one transaction by
// appending more than the cap at once.
func TestAppendHistory_PrunesByCount(t *testing.T) {
	s := New(newDB(t))
	ctx := context.Background()

	over := resource.MaxSamplesPerBackend + 2
	batch := make([]resource.Usage, 0, over)
	for i := 0; i < over; i++ {
		batch = append(batch, resource.Usage{Backend: "x", Measured: true, CPUPercent: float64(i),
			ObservedAt: t0.Add(time.Duration(i) * time.Second)})
	}
	if err := s.AppendHistory(ctx, batch); err != nil {
		t.Fatal(err)
	}
	got, err := s.History(ctx, "x", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != resource.MaxSamplesPerBackend {
		t.Fatalf("kept %d rows, want the cap %d", len(got), resource.MaxSamplesPerBackend)
	}
	// The newest are kept: the oldest surviving is index (over-cap).
	if want := float64(over - resource.MaxSamplesPerBackend); got[0].CPUPercent != want {
		t.Errorf("oldest surviving = %v, want %v (the newest cap rows)", got[0].CPUPercent, want)
	}
}

// TestAppendHistory_NoMeasuredSampleIsNoOp: a round with only placeholders
// writes nothing and does not fail.
func TestAppendHistory_NoMeasuredSampleIsNoOp(t *testing.T) {
	s := New(newDB(t))
	ctx := context.Background()
	if err := s.AppendHistory(ctx, []resource.Usage{{Backend: "x", Measured: false, Note: "down"}}); err != nil {
		t.Fatalf("AppendHistory with no measured sample: %v", err)
	}
	if got, _ := s.History(ctx, "x", time.Time{}); len(got) != 0 {
		t.Errorf("history = %+v, want empty", got)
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
