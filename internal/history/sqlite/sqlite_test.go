package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/history"
	"github.com/bunnyiesart/Gatte/internal/store"
)

// xorEnc is a reversible stand-in for the age sealer: it XORs every byte and
// prefixes a version tag, so an empty body seals to a NON-empty ciphertext and
// no plaintext byte survives in the stored ciphertext. It lets a test assert
// both the round-trip and the encrypted-at-rest property without a real key.
type xorEnc struct{}

const xorKey = 0x5A

func (xorEnc) Seal(p []byte) ([]byte, error) {
	out := make([]byte, len(p)+1)
	out[0] = 0x01
	for i, b := range p {
		out[i+1] = b ^ xorKey
	}
	return out, nil
}

func (xorEnc) Open(c []byte) ([]byte, error) {
	if len(c) == 0 || c[0] != 0x01 {
		return nil, fmt.Errorf("xorEnc: bad ciphertext")
	}
	out := make([]byte, len(c)-1)
	for i, b := range c[1:] {
		out[i] = b ^ xorKey
	}
	return out, nil
}

// failSeal is a sealer whose key is unusable: Seal always fails. It stands for
// the moment the age key goes away under a running store.
type failSeal struct{ xorEnc }

func (failSeal) Seal([]byte) ([]byte, error) { return nil, errors.New("failSeal: no key") }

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

func rec(tool, sub string, args, result string, at time.Time) history.Record {
	return history.Record{
		Tool: tool, Upstream: "edr", Subject: sub,
		Arguments: []byte(args), Result: []byte(result),
		Requested: at, Completed: at.Add(time.Second),
	}
}

func TestAppendAndPage_RoundTrips(t *testing.T) {
	db := openMigrated(t)
	s := New(db, xorEnc{}, history.Retention{MaxCount: 100})
	ctx := context.Background()

	t0 := time.Unix(1000, 0).UTC()
	first := rec("edr.isolate_host", "sub-ana", `{"host":"h-1"}`, `{"ok":true}`, t0)
	second := rec("casemgmt.close_case", "sub-ivan", `{"case":"C-7"}`, "", t0.Add(time.Minute))
	second.Decision = "forwarded edited"
	for _, r := range []history.Record{first, second} {
		if err := s.Append(ctx, r); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}

	page, err := s.Page(ctx, history.Query{})
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if len(page) != 2 {
		t.Fatalf("Page len = %d, want 2", len(page))
	}
	// Newest first.
	if page[0].Tool != "casemgmt.close_case" || page[1].Tool != "edr.isolate_host" {
		t.Fatalf("Page order = [%q %q], want newest first", page[0].Tool, page[1].Tool)
	}
	if string(page[1].Arguments) != `{"host":"h-1"}` || string(page[1].Result) != `{"ok":true}` {
		t.Errorf("row bodies did not round-trip: args=%q result=%q", page[1].Arguments, page[1].Result)
	}
	if page[0].Decision != "forwarded edited" {
		t.Errorf("decision = %q, want 'forwarded edited'", page[0].Decision)
	}
	// The empty result of the second call round-trips as empty, not an error.
	if len(page[0].Result) != 0 {
		t.Errorf("empty result opened to %q, want empty", page[0].Result)
	}
}

func TestStoredBodiesAreCiphertext(t *testing.T) {
	db := openMigrated(t)
	s := New(db, xorEnc{}, history.Retention{MaxCount: 100})
	ctx := context.Background()

	secret := `{"host":"VERY-SECRET-HOST","ioc":"evil.example"}`
	if err := s.Append(ctx, rec("edr.isolate_host", "sub-ana", secret, "RESULT-SECRET", time.Unix(1, 0).UTC())); err != nil {
		t.Fatalf("Append: %v", err)
	}

	var argsC, resultC []byte
	if err := db.QueryRow(`SELECT args_cipher, result_cipher FROM call_history`).Scan(&argsC, &resultC); err != nil {
		t.Fatalf("read ciphertext: %v", err)
	}
	// The plaintext body must not survive anywhere in what was written.
	if bytes.Contains(argsC, []byte("VERY-SECRET-HOST")) || bytes.Contains(argsC, []byte("evil.example")) {
		t.Error("the stored arguments contain plaintext; they were not sealed at rest")
	}
	if bytes.Contains(resultC, []byte("RESULT-SECRET")) {
		t.Error("the stored result contains plaintext; it was not sealed at rest")
	}
	if len(argsC) == 0 || len(resultC) == 0 {
		t.Error("a sealed body is empty; Seal must produce a non-empty ciphertext")
	}
}

func TestPruneByCount_KeepsNewest(t *testing.T) {
	db := openMigrated(t)
	s := New(db, xorEnc{}, history.Retention{MaxCount: 3})
	ctx := context.Background()

	base := time.Unix(1000, 0).UTC()
	for i := 0; i < 5; i++ {
		r := rec(fmt.Sprintf("tool-%d", i), "sub", "args", "res", base.Add(time.Duration(i)*time.Minute))
		if err := s.Append(ctx, r); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if n := count(t, db); n != 3 {
		t.Fatalf("row count = %d, want 3 (pruned to MaxCount)", n)
	}
	page, err := s.Page(ctx, history.Query{})
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	// The three newest (tool-4, tool-3, tool-2) survive; tool-0/1 are gone.
	if page[0].Tool != "tool-4" || page[2].Tool != "tool-2" {
		t.Errorf("after count-prune kept %q..%q, want tool-4..tool-2", page[0].Tool, page[2].Tool)
	}
}

func TestPruneByAge_DropsOld(t *testing.T) {
	db := openMigrated(t)
	s := New(db, xorEnc{}, history.Retention{MaxAge: time.Hour})
	ctx := context.Background()

	t0 := time.Unix(1_000_000, 0).UTC()
	s.now = func() time.Time { return t0 }
	if err := s.Append(ctx, rec("old.tool", "sub", "a", "r", t0)); err != nil {
		t.Fatalf("Append old: %v", err)
	}
	// Advance the clock past the retention age, then write again: the first row
	// is now older than MaxAge and is pruned on this write.
	s.now = func() time.Time { return t0.Add(2 * time.Hour) }
	if err := s.Append(ctx, rec("new.tool", "sub", "a", "r", t0.Add(2*time.Hour))); err != nil {
		t.Fatalf("Append new: %v", err)
	}
	page, err := s.Page(ctx, history.Query{})
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if len(page) != 1 || page[0].Tool != "new.tool" {
		t.Fatalf("after age-prune = %+v, want only new.tool", toolsOf(page))
	}
}

// TestPruneByAge_SubSecondBoundary pins the cutoff to a whole second and
// writes rows a fraction of a second on either side. The age prune compares
// timestamps as SQL text, so it only keeps the right rows if that text sorts
// chronologically -- which RFC3339Nano (trailing zeros trimmed) does NOT:
// "...00.4Z" sorts before "...00Z". This fails with the trimmed layout and
// passes with the fixed-width one.
func TestPruneByAge_SubSecondBoundary(t *testing.T) {
	db := openMigrated(t)
	s := New(db, xorEnc{}, history.Retention{MaxAge: time.Hour})
	ctx := context.Background()

	// cutoff = now - MaxAge lands exactly on a whole second (zero nanoseconds).
	cutoffSec := time.Date(2026, 1, 1, 11, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return cutoffSec.Add(time.Hour) }

	// 0.4 s NEWER than the cutoff: within retention, must SURVIVE.
	if err := s.Append(ctx, rec("keep.tool", "sub", "a", "r", cutoffSec.Add(400*time.Millisecond))); err != nil {
		t.Fatalf("Append newer: %v", err)
	}
	// 0.4 s OLDER than the cutoff: must be pruned.
	if err := s.Append(ctx, rec("drop.tool", "sub", "a", "r", cutoffSec.Add(-400*time.Millisecond))); err != nil {
		t.Fatalf("Append older: %v", err)
	}
	page, err := s.Page(ctx, history.Query{})
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if len(page) != 1 || page[0].Tool != "keep.tool" {
		t.Fatalf("sub-second age prune kept %v, want only keep.tool (the 0.4s-newer row survives, the 0.4s-older is pruned)", toolsOf(page))
	}
}

func TestNew_PanicsOnNilEncryptor(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("New(nil Encryptor) did not panic; the fail-closed contract must be enforced")
		}
	}()
	New(openMigrated(t), nil, history.Retention{MaxCount: 10})
}

func TestAppend_RejectsInvalidAndWritesNothing(t *testing.T) {
	db := openMigrated(t)
	s := New(db, xorEnc{}, history.Retention{MaxCount: 100})
	ctx := context.Background()

	bad := history.Record{Upstream: "edr", Subject: "sub", Requested: time.Unix(1, 0).UTC()} // no Tool
	if err := s.Append(ctx, bad); !errors.Is(err, history.ErrInvalid) {
		t.Fatalf("Append(no tool) = %v, want ErrInvalid", err)
	}
	if n := count(t, db); n != 0 {
		t.Errorf("an invalid record wrote %d rows, want 0", n)
	}
}

func TestAppend_SealFailureWritesNothing(t *testing.T) {
	db := openMigrated(t)
	s := New(db, failSeal{}, history.Retention{MaxCount: 100})
	ctx := context.Background()

	err := s.Append(ctx, rec("edr.isolate_host", "sub", "a", "r", time.Unix(1, 0).UTC()))
	if err == nil {
		t.Fatal("Append with a failing sealer returned nil; it must fail closed")
	}
	if n := count(t, db); n != 0 {
		t.Errorf("a seal failure wrote %d rows, want 0 (never plaintext as a fallback)", n)
	}
}

func count(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM call_history`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func toolsOf(vs []history.View) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.Tool
	}
	return out
}
