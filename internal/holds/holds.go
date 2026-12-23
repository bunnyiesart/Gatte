// Package holds is the per-call hold-and-approve registry of ADR-0066: the
// in-memory state a sensitive, opted-in tool call waits on, strictly
// between the gateway's `allowed` record and the forward to the upstream.
//
// # What lives here, and what does not
//
// This package holds only the domain: the registry of pending holds, the
// per-subject budget that bounds them (ADR-0066 Decisão 6), and the
// channel one Dispatch goroutine blocks on until an operator decides or
// the gateway's timer fires. It owns no clock and no SQL -- the gateway
// supplies `now` and the deadline, and the durable mirror is a separate
// adapter behind Store -- so that the blocking semantics are testable with
// no backend and no sleep, the same ports/adapters split internal/quota
// draws.
//
// The in-memory Registry is authoritative for the wait and for the live
// `hold list`. The Store is an offline mirror only: a hold whose goroutine
// has died can never be resolved, so a restart starts with an empty
// registry and an empty table (ClearStale, in the sqlite adapter).
package holds

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// ErrTooManyPending is Create's refusal when the subject already holds
// max_pending_per_analyst pending holds (ADR-0066 Decisão 6). The budget
// is the subject's own, distinct from the ADR-0035 call-slot cap: a held
// call returns its call slot on entering the wait and counts here instead,
// so a slow operator never starves the analyst's routine reads.
var ErrTooManyPending = errors.New("holds: too many pending holds for this analyst")

// Resolution is an operator's decision on one hold, carried to the waiting
// Dispatch goroutine over the hold's channel. Operator is the identity the
// trail attributes the decision to -- "who let this act out" (ADR-0066
// Decisão 4/5).
//
// Replace and Args carry the modify-before-forward of ADR-0070: when
// Approved is true and Replace is true, Args is the edited argument body the
// call is forwarded with, in place of the original. Args never leaves the
// serve process's memory -- it rides this in-memory channel, never SQLite or
// the volume (ADR-0070 Decisão 2). Replace is false for a plain forward and
// is meaningless when Approved is false (a drop forwards nothing).
type Resolution struct {
	Approved bool
	Operator string
	Replace  bool
	Args     json.RawMessage
}

// Hold is one sensitive call parked between the `allowed` record and the
// forward. It is created by the Dispatch goroutine, which is also its sole
// owner: that goroutine blocks on Wait and, on any exit, calls
// Registry.Remove. An operator resolves it through Registry.Resolve.
type Hold struct {
	ID       string
	Subject  string
	Tool     string
	Upstream string
	// ArgsHash is a hex SHA-256 of the call arguments. It is the only
	// fingerprint of the body that the durable mirror keeps (ADR-0066
	// Decisão 4); the plaintext in Args below is never mirrored.
	ArgsHash string
	// Args is the plaintext argument body, held in memory only for the life
	// of the active hold so an operator can inspect and edit it before the
	// forward (ADR-0070 Decisão 2). It is never written to the mirror, the
	// control table or any file: View (the mirror projection) deliberately
	// omits it, and only Active carries it to the live loopback channel.
	Args     json.RawMessage
	Created  time.Time
	Deadline time.Time
	// resolve is buffered with capacity one so Resolve never blocks and a
	// single resolution wins: the first send fills the buffer, a second
	// finds it full and reports the hold already resolved.
	resolve chan Resolution
}

// Wait is the channel the Dispatch goroutine selects on, beside the
// gateway's timeout and the caller's context.
func (h *Hold) Wait() <-chan Resolution { return h.resolve }

// View is a read-only projection of a pending hold, for `hold list` and the
// durable mirror. It carries the hash, never the plaintext body: a View may
// be written to SQLite, and the body may not (ADR-0066 Decisão 4).
type View struct {
	ID       string
	Subject  string
	Tool     string
	Upstream string
	ArgsHash string
	Created  time.Time
	Deadline time.Time
}

// Active is a read-only projection of a pending hold that DOES carry the
// plaintext argument body (ADR-0070 Decisão 2), for the live loopback
// channel an operator inspects and modifies a held call over. It is never
// persisted: nothing writes an Active to SQLite or a file, by contract, which
// is why it is a separate type from View rather than a field on it.
type Active struct {
	ID       string
	Subject  string
	Tool     string
	Upstream string
	Args     json.RawMessage
	Created  time.Time
	Deadline time.Time
}

// Registry is the live set of pending holds, guarded by its own mutex.
type Registry struct {
	mu         sync.Mutex
	maxPending int
	holds      map[string]*Hold
	perSubject map[string]int
}

// NewRegistry returns a Registry bounding each subject to maxPending
// pending holds. A maxPending below one is raised to one: a registry that
// could hold nothing would make every opted-in sensitive call fail with a
// budget error it could never satisfy.
func NewRegistry(maxPending int) *Registry {
	if maxPending < 1 {
		maxPending = 1
	}
	return &Registry{
		maxPending: maxPending,
		holds:      map[string]*Hold{},
		perSubject: map[string]int{},
	}
}

// Create records a new pending hold for subject, or returns
// ErrTooManyPending when the subject is already at its budget. created and
// deadline come from the gateway's clock; this package reads neither.
//
// args is the plaintext argument body, kept in memory on the hold so an
// operator can inspect and edit it (ADR-0070); argsHash is its durable
// fingerprint for the mirror. The two are passed separately on purpose: the
// caller hashes once and the registry never derives one from the other, so a
// future caller cannot accidentally mirror the plaintext by passing it where
// the hash is expected.
func (r *Registry) Create(subject, tool, upstream, argsHash string, args json.RawMessage, created, deadline time.Time) (*Hold, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.perSubject[subject] >= r.maxPending {
		return nil, ErrTooManyPending
	}
	h := &Hold{
		ID:       newID(),
		Subject:  subject,
		Tool:     tool,
		Upstream: upstream,
		ArgsHash: argsHash,
		Args:     args,
		Created:  created,
		Deadline: deadline,
		resolve:  make(chan Resolution, 1),
	}
	r.holds[h.ID] = h
	r.perSubject[subject]++
	return h, nil
}

// Resolve delivers res to the hold named by id and reports whether it was
// delivered. It does not remove the hold: the Dispatch goroutine that owns
// it removes it on waking (Remove), so a decision and a timeout cannot
// double-count the budget. A second Resolve on the same hold finds the
// buffer full and returns false -- the hold is already decided.
func (r *Registry) Resolve(id string, res Resolution) (*Hold, bool) {
	r.mu.Lock()
	h, ok := r.holds[id]
	r.mu.Unlock()
	if !ok {
		return nil, false
	}
	select {
	case h.resolve <- res:
		return h, true
	default:
		return nil, false
	}
}

// Remove deletes the hold named by id and frees its budget. It is
// idempotent: removing a hold that is already gone does nothing, so the
// owning goroutine may call it on every exit path without tracking which
// one fired.
func (r *Registry) Remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.holds[id]
	if !ok {
		return
	}
	delete(r.holds, id)
	if r.perSubject[h.Subject]--; r.perSubject[h.Subject] <= 0 {
		delete(r.perSubject, h.Subject)
	}
}

// Max is the per-subject pending-hold budget, for the typed refusal a
// caller at its limit is told.
func (r *Registry) Max() int { return r.maxPending }

// Get returns the hold named by id, or nil.
func (r *Registry) Get(id string) *Hold {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.holds[id]
}

// List is every pending hold, as read-only views, in no guaranteed order.
func (r *Registry) List() []View {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]View, 0, len(r.holds))
	for _, h := range r.holds {
		out = append(out, View{
			ID:       h.ID,
			Subject:  h.Subject,
			Tool:     h.Tool,
			Upstream: h.Upstream,
			ArgsHash: h.ArgsHash,
			Created:  h.Created,
			Deadline: h.Deadline,
		})
	}
	return out
}

// Active is every pending hold with its plaintext argument body, for the live
// loopback channel (ADR-0070 Decisão 2), in no guaranteed order. It is the
// only read that exposes the body, and only into memory: its callers forward
// it over the loopback intercept channel and never to a store.
func (r *Registry) Active() []Active {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Active, 0, len(r.holds))
	for _, h := range r.holds {
		out = append(out, Active{
			ID:       h.ID,
			Subject:  h.Subject,
			Tool:     h.Tool,
			Upstream: h.Upstream,
			Args:     h.Args,
			Created:  h.Created,
			Deadline: h.Deadline,
		})
	}
	return out
}

// newID is a random 128-bit hex identifier. crypto/rand so two holds
// created in the same nanosecond never collide and an id carries no
// structure a caller could predict.
func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// rand.Read does not fail on the platforms this runs on; if it
		// ever did, a time-derived fallback still yields a usable unique
		// id rather than panicking a request goroutine.
		return hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(b)
}
