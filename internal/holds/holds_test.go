package holds

// The Registry exercised directly, with no SQLite and no gateway: the domain
// of ADR-0066 -- the per-subject budget, the deliver-once channel, the
// idempotent Remove that frees the budget -- in isolation, matching the
// package's ports/adapters claim.

import (
	"encoding/json"
	"testing"
	"time"
)

func mk(r *Registry, subject string) (*Hold, error) {
	now := time.Unix(0, 0).UTC()
	return r.Create(subject, "edr.isolate_host", "edr", "argshash", json.RawMessage(`{"host":"h1"}`), now, now.Add(time.Minute))
}

// Create honours the per-subject budget and refuses the one past it with
// ErrTooManyPending (Decisão 6).
func TestRegistry_CreateHonoursTheBudget(t *testing.T) {
	r := NewRegistry(2)
	for i := 0; i < 2; i++ {
		if _, err := mk(r, "sub"); err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
	}
	if _, err := mk(r, "sub"); err != ErrTooManyPending {
		t.Fatalf("third Create = %v, want ErrTooManyPending", err)
	}
	// Another subject keeps its own budget.
	if _, err := mk(r, "other"); err != nil {
		t.Fatalf("Create for a second subject = %v, want it allowed", err)
	}
}

// NewRegistry raises a sub-one max to one: a registry that could hold nothing
// would fail every opted-in sensitive call with a budget error it could never
// satisfy.
func TestRegistry_SubOneMaxBecomesOne(t *testing.T) {
	for _, max := range []int{0, -3} {
		r := NewRegistry(max)
		if r.Max() != 1 {
			t.Errorf("NewRegistry(%d).Max() = %d, want 1", max, r.Max())
		}
		if _, err := mk(r, "sub"); err != nil {
			t.Errorf("max %d: first Create = %v, want it allowed", max, err)
		}
		if _, err := mk(r, "sub"); err != ErrTooManyPending {
			t.Errorf("max %d: second Create = %v, want ErrTooManyPending", max, err)
		}
	}
}

// Resolve delivers once: a second Resolve finds the buffer full, and an
// unknown id is never delivered.
func TestRegistry_ResolveDeliversOnce(t *testing.T) {
	r := NewRegistry(2)
	h, err := mk(r, "sub")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Resolve("no-such-id", Resolution{Approved: true}); ok {
		t.Fatal("Resolve of an unknown id reported delivered")
	}
	if _, ok := r.Resolve(h.ID, Resolution{Approved: true, Operator: "op"}); !ok {
		t.Fatal("first Resolve reported not delivered")
	}
	if _, ok := r.Resolve(h.ID, Resolution{Approved: false}); ok {
		t.Fatal("second Resolve reported delivered; the hold is already decided")
	}
	got := <-h.Wait()
	if !got.Approved || got.Operator != "op" {
		t.Fatalf("delivered resolution = %+v, want the first", got)
	}
}

// Remove is idempotent and frees the per-subject budget; perSubject is deleted
// at zero so a subject that comes and goes leaves no count behind.
func TestRegistry_RemoveIsIdempotentAndFreesTheBudget(t *testing.T) {
	r := NewRegistry(1)
	h, err := mk(r, "sub")
	if err != nil {
		t.Fatal(err)
	}
	r.Remove(h.ID)
	r.Remove(h.ID) // idempotent: removing a gone hold does nothing
	if _, ok := r.perSubject["sub"]; ok {
		t.Fatalf("perSubject still carries the subject at zero: %v", r.perSubject)
	}
	// The budget is free again.
	if _, err := mk(r, "sub"); err != nil {
		t.Fatalf("Create after Remove = %v, want the budget freed", err)
	}
}

// List projects every field of a pending hold into a View.
func TestRegistry_ListProjectsEveryField(t *testing.T) {
	r := NewRegistry(2)
	now := time.Unix(100, 0).UTC()
	deadline := now.Add(5 * time.Minute)
	h, err := r.Create("sub", "edr.isolate_host", "edr", "abc123", json.RawMessage(`{"host":"h1"}`), now, deadline)
	if err != nil {
		t.Fatal(err)
	}
	views := r.List()
	if len(views) != 1 {
		t.Fatalf("List len = %d, want 1", len(views))
	}
	want := View{ID: h.ID, Subject: "sub", Tool: "edr.isolate_host", Upstream: "edr", ArgsHash: "abc123", Created: now, Deadline: deadline}
	if views[0] != want {
		t.Fatalf("View = %+v, want %+v", views[0], want)
	}
}

// Active carries the plaintext argument body that View withholds (ADR-0070
// Decisão 2): the live channel reads the body, the mirror never does.
func TestRegistry_ActiveCarriesPlaintextArgs(t *testing.T) {
	r := NewRegistry(2)
	now := time.Unix(100, 0).UTC()
	body := json.RawMessage(`{"host":"h-7"}`)
	h, err := r.Create("sub", "edr.isolate_host", "edr", "abc123", body, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	active := r.Active()
	if len(active) != 1 {
		t.Fatalf("Active len = %d, want 1", len(active))
	}
	if active[0].ID != h.ID || string(active[0].Args) != string(body) {
		t.Fatalf("Active = %+v, want the id and the plaintext body %s", active[0], body)
	}
	// The mirror projection carries only the hash, never the body.
	if v := r.List(); len(v) != 1 || v[0].ArgsHash != "abc123" {
		t.Fatalf("List = %+v, want the hash projection", v)
	}
}

// Get returns the hold, then nil after Remove.
func TestRegistry_GetThenNilAfterRemove(t *testing.T) {
	r := NewRegistry(1)
	h, err := mk(r, "sub")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Get(h.ID); got == nil || got.ID != h.ID {
		t.Fatalf("Get = %+v, want the hold", got)
	}
	r.Remove(h.ID)
	if got := r.Get(h.ID); got != nil {
		t.Fatalf("Get after Remove = %+v, want nil", got)
	}
}
