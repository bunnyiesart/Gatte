package gateway

// The per-call hold-and-approve interceptor (design/adr/0066), driven
// entirely in-process through the g.PendingHolds / g.ApproveHold /
// g.DenyHold seam and the injected `after` timer, so every case is
// deterministic with no backend and no sleep in the control path. The one
// sleep here is a bounded poll waiting for a goroutine's Dispatch to reach
// the hold -- not the hold's own deadline, which the injected timer fires.

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/access"
	"github.com/bunnyiesart/Gatte/internal/audit"
	"github.com/bunnyiesart/Gatte/internal/holds"
)

type holdOpts struct {
	after         func(time.Duration) <-chan time.Time
	timeout       time.Duration
	maxPending    int
	maxConcurrent int
	// holdsStore, when set, is the mirror the gateway reflects pending holds
	// into, so a test can assert the row is inserted and deleted.
	holdsStore holds.Store
}

// newHoldHarness builds a gateway that holds edr.isolate_host (sensitive,
// approved-as-advertised, granted to a non-read role) and serves
// threatintel.lookup_ip (safe) without holding it.
func newHoldHarness(t *testing.T, o holdOpts) *harness {
	t.Helper()
	if o.timeout == 0 {
		o.timeout = time.Hour // never fires unless the test sends on `after`
	}
	if o.maxPending == 0 {
		o.maxPending = 2
	}
	h := newHarness(t, "edr.isolate_host", "threatintel.lookup_ip")
	h.cfg.HeldTools = []string{"edr.isolate_host"}
	h.cfg.HoldTimeout = o.timeout
	h.cfg.MaxPendingHoldsPerAnalyst = o.maxPending
	h.cfg.MaxConcurrentCallsPerAnalyst = o.maxConcurrent
	h.cfg.After = o.after
	h.cfg.HoldsStore = o.holdsStore
	h.restart()

	h.register("edr")
	h.register("threatintel")
	h.serve("edr", sensitiveDef("isolate_host", "isolate a host"))
	h.serve("threatintel", def("lookup_ip", "look up an ip"))
	h.mustConnect()
	h.approveAndClear("edr", "isolate_host")
	h.approve("threatintel", "lookup_ip")
	h.applyRoles(access.Role{
		Name:    "dfir-lead",
		Tools:   []string{"edr.isolate_host", "threatintel.lookup_ip"},
		NonRead: true,
	})
	return h
}

type dispatchResult struct {
	res Result
	err error
}

// dispatchAsync runs Dispatch in a goroutine under ctx, so a test can
// approve or time out the hold it blocks on. The buffered channel carries
// the one result back.
func (h *harness) dispatchAsync(ctx context.Context, tool string) <-chan dispatchResult {
	ch := make(chan dispatchResult, 1)
	go func() {
		res, err := h.gw.Dispatch(ctx, fromAnalyst, tool, json.RawMessage(`{}`))
		ch <- dispatchResult{res, err}
	}()
	return ch
}

// waitPending blocks until the live queue holds exactly n, or fails. A
// short bounded poll: the goroutine above has to reach step 5½ first.
func (h *harness) waitPending(n int) {
	h.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(h.gw.PendingHolds()) == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	h.t.Fatalf("pending holds = %d, want %d (the held call never parked)", len(h.gw.PendingHolds()), n)
}

func (h *harness) setResult(server string, r Result) {
	up := h.dialer.upstream(server)
	up.mu.Lock()
	up.result = r
	up.mu.Unlock()
}

// (a) hold -> approve -> forward.
func TestHold_ApprovedCallIsForwarded(t *testing.T) {
	h := newHoldHarness(t, holdOpts{})
	want := Result{Content: json.RawMessage(`{"isolated":true}`)}
	h.setResult("edr", want)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.dispatchAsync(ctx, "edr.isolate_host")
	h.waitPending(1)

	id := h.gw.PendingHolds()[0].ID
	if err := h.gw.ApproveHold(id, "operator-x"); err != nil {
		t.Fatalf("ApproveHold: %v", err)
	}

	got := <-done
	if got.err != nil {
		t.Fatalf("Dispatch after approval = %v, want the forwarded result", got.err)
	}
	if string(got.res.Content) != string(want.Content) {
		t.Fatalf("Dispatch returned %s, want the mock's %s", got.res.Content, want.Content)
	}
	if calls := h.dialer.upstream("edr").callLog(); len(calls) != 1 {
		t.Fatalf("upstream CallTool count = %d, want exactly 1", len(calls))
	}
	rows := h.auditRows()
	if !hasRow(rows, audit.OutcomeAllowed, "", analyst.Subject) {
		t.Fatalf("no allowed row for the dispatched call: %+v", rows)
	}
	if !hasRow(rows, audit.OutcomeAllowed, reasonHoldApproved, "operator-x") {
		t.Fatalf("no hold-approved row carrying the operator: %+v", rows)
	}
	if len(h.gw.PendingHolds()) != 0 {
		t.Fatalf("hold not cleared after approval: %+v", h.gw.PendingHolds())
	}
}

// (b) deny -> refuse.
func TestHold_DeniedCallIsRefused(t *testing.T) {
	h := newHoldHarness(t, holdOpts{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.dispatchAsync(ctx, "edr.isolate_host")
	h.waitPending(1)

	id := h.gw.PendingHolds()[0].ID
	if err := h.gw.DenyHold(id, "operator-x"); err != nil {
		t.Fatalf("DenyHold: %v", err)
	}

	got := <-done
	var denied *HoldDeniedError
	if !errors.As(got.err, &denied) {
		t.Fatalf("Dispatch after denial = %v, want *HoldDeniedError", got.err)
	}
	if calls := h.dialer.upstream("edr").callLog(); len(calls) != 0 {
		t.Fatalf("upstream was reached on a denied call: %+v", calls)
	}
	rows := h.auditRows()
	if !hasRow(rows, audit.OutcomeAllowed, "", analyst.Subject) {
		t.Fatalf("no allowed row before the denial: %+v", rows)
	}
	if !hasRow(rows, audit.OutcomeDenied, reasonHoldDenied, "operator-x") {
		t.Fatalf("no hold-denied row carrying the operator: %+v", rows)
	}
}

// (c) timeout -> fail closed, through the injected timer, no real time.
func TestHold_TimedOutCallFailsClosed(t *testing.T) {
	fire := make(chan time.Time, 1)
	h := newHoldHarness(t, holdOpts{after: func(time.Duration) <-chan time.Time { return fire }})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.dispatchAsync(ctx, "edr.isolate_host")
	h.waitPending(1)

	fire <- time.Now() // the deadline passes, deterministically

	got := <-done
	var expired *HoldTimedOutError
	if !errors.As(got.err, &expired) {
		t.Fatalf("Dispatch after timeout = %v, want *HoldTimedOutError", got.err)
	}
	if calls := h.dialer.upstream("edr").callLog(); len(calls) != 0 {
		t.Fatalf("upstream was reached on a timed-out call: %+v", calls)
	}
	rows := h.auditRows()
	if !hasRow(rows, audit.OutcomeAllowed, "", analyst.Subject) {
		t.Fatalf("no allowed row before the timeout: %+v", rows)
	}
	if !hasRow(rows, audit.OutcomeDenied, reasonHoldTimedOut, analyst.Subject) {
		t.Fatalf("no hold-timed-out row: %+v", rows)
	}
}

// (d) a safe read is never held: straight through, no goroutine, no queue.
func TestHold_SafeReadIsNotHeld(t *testing.T) {
	h := newHoldHarness(t, holdOpts{})
	want := Result{Content: json.RawMessage(`{"asn":"AS1"}`)}
	h.setResult("threatintel", want)

	res, err := h.gw.Dispatch(context.Background(), fromAnalyst, "threatintel.lookup_ip", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Dispatch(threatintel.lookup_ip) = %v, want the result directly", err)
	}
	if string(res.Content) != string(want.Content) {
		t.Fatalf("Dispatch returned %s, want %s", res.Content, want.Content)
	}
	if len(h.gw.PendingHolds()) != 0 {
		t.Fatalf("a safe read was parked: %+v", h.gw.PendingHolds())
	}
	if calls := h.dialer.upstream("threatintel").callLog(); len(calls) != 1 {
		t.Fatalf("safe read CallTool count = %d, want exactly 1", len(calls))
	}
}

// (e)(i) a parked call hands its concurrency slot back (ADR-0066 Decisão 6):
// with the cap at one, a routine read on the same subject still succeeds
// while a sensitive call is held, which it could not do if the hold kept
// the slot.
func TestHold_ParkedCallReleasesItsConcurrencySlot(t *testing.T) {
	h := newHoldHarness(t, holdOpts{maxConcurrent: 1})
	h.setResult("threatintel", Result{Content: json.RawMessage(`{"ok":true}`)})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.dispatchAsync(ctx, "edr.isolate_host")
	h.waitPending(1)

	// The sensitive call holds the cap's only slot only if the hold kept
	// it; Decisão 6 says it did not, so this read goes through.
	if _, err := h.gw.Dispatch(context.Background(), fromAnalyst, "threatintel.lookup_ip", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("routine read while a sensitive call is held = %v, want it served (the slot was not released)", err)
	}

	// Let the held goroutine exit cleanly.
	id := h.gw.PendingHolds()[0].ID
	if err := h.gw.DenyHold(id, "operator-x"); err != nil {
		t.Fatalf("DenyHold: %v", err)
	}
	<-done
}

// (e)(ii) pending holds are bounded by their own budget, not the call-slot
// cap: a sensitive call past max_pending_per_analyst is refused with
// *HoldBudgetError and never enters the queue.
func TestHold_PendingHoldsAreBoundedByTheirBudget(t *testing.T) {
	h := newHoldHarness(t, holdOpts{maxPending: 2, maxConcurrent: 4})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := 0; i < 2; i++ {
		h.dispatchAsync(ctx, "edr.isolate_host")
	}
	h.waitPending(2)

	// The third sensitive call is refused synchronously at the budget,
	// without parking.
	_, err := h.gw.Dispatch(context.Background(), fromAnalyst, "edr.isolate_host", json.RawMessage(`{}`))
	var budget *HoldBudgetError
	if !errors.As(err, &budget) {
		t.Fatalf("third held call = %v, want *HoldBudgetError", err)
	}
	if n := len(h.gw.PendingHolds()); n != 2 {
		t.Fatalf("pending holds = %d, want it never to pass the budget of 2", n)
	}
	if calls := h.dialer.upstream("edr").callLog(); len(calls) != 0 {
		t.Fatalf("a budget-refused call reached the upstream: %+v", calls)
	}
}

// fakeHoldsStore is an in-memory holds.Store that records the state of every
// mirrored hold, so a test can assert the row was inserted and then deleted.
type fakeHoldsStore struct {
	mu   sync.Mutex
	rows map[string]string // id -> state; absent once deleted
}

func newFakeHoldsStore() *fakeHoldsStore { return &fakeHoldsStore{rows: map[string]string{}} }

func (f *fakeHoldsStore) Insert(_ context.Context, h *holds.Hold) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[h.ID] = holds.StatePending
	return nil
}

func (f *fakeHoldsStore) SetState(_ context.Context, id, state string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[id] = state
	return nil
}

func (f *fakeHoldsStore) Delete(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rows, id)
	return nil
}

func (f *fakeHoldsStore) has(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.rows[id]
	return ok
}

// (f) the caller hangs up while held: the error unwraps to context.Canceled
// (not a timeout), the mirror row is dropped, the per-subject budget is freed,
// and the trail carries the distinct 'hold caller canceled' reason (nit 1).
func TestHold_CallerCancelWhileHeld(t *testing.T) {
	mirror := newFakeHoldsStore()
	h := newHoldHarness(t, holdOpts{holdsStore: mirror})

	ctx, cancel := context.WithCancel(context.Background())
	done := h.dispatchAsync(ctx, "edr.isolate_host")
	h.waitPending(1)
	id := h.gw.PendingHolds()[0].ID
	if !mirror.has(id) {
		t.Fatalf("the held call is not in the mirror: %+v", mirror.rows)
	}

	cancel() // the caller hangs up while the call is parked

	got := <-done
	if !errors.Is(got.err, context.Canceled) {
		t.Fatalf("Dispatch after caller cancel = %v, want it to unwrap to context.Canceled", got.err)
	}
	if mirror.has(id) {
		t.Fatalf("the mirror still holds the canceled call: %+v", mirror.rows)
	}
	if n := len(h.gw.PendingHolds()); n != 0 {
		t.Fatalf("pending holds = %d after cancel, want the budget freed", n)
	}
	if calls := h.dialer.upstream("edr").callLog(); len(calls) != 0 {
		t.Fatalf("a canceled held call reached the upstream: %+v", calls)
	}
	rows := h.auditRows()
	if !hasRow(rows, audit.OutcomeDenied, reasonHoldCanceled, analyst.Subject) {
		t.Fatalf("no 'hold caller canceled' row; a cancel must not read as a timeout: %+v", rows)
	}
	if hasRow(rows, audit.OutcomeDenied, reasonHoldTimedOut, analyst.Subject) {
		t.Fatalf("a caller cancel was recorded as a timeout: %+v", rows)
	}
}

// (g) the hold is approved but the call slot cannot be reacquired, because a
// routine read on the same subject took the only slot while it was parked
// (ADR-0066 Decisão 6, holds.go lines 152-156). The approval is a real
// decision -- the 'hold approved' row is written -- and then the call is
// refused with the concurrency limit, with its own refusal row; it never
// reaches the upstream.
func TestHold_ApprovedButSlotReacquireFails(t *testing.T) {
	h := newHoldHarness(t, holdOpts{maxConcurrent: 1})
	// The routine read records its call and then blocks on its context, so a
	// poll of its call log proves it holds the subject's only slot.
	read := h.dialer.upstream("threatintel")
	read.mu.Lock()
	read.waitForCtx = true
	read.mu.Unlock()

	hctx, hcancel := context.WithCancel(context.Background())
	defer hcancel()
	held := h.dispatchAsync(hctx, "edr.isolate_host")
	h.waitPending(1)

	// Occupy the subject's only slot with a parked read.
	readCtx, readCancel := context.WithCancel(context.Background())
	readDone := h.dispatchAsync(readCtx, "threatintel.lookup_ip")
	deadline := time.Now().Add(2 * time.Second)
	for len(read.callLog()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(read.callLog()) == 0 {
		t.Fatal("the routine read never acquired the slot")
	}

	id := h.gw.PendingHolds()[0].ID
	if err := h.gw.ApproveHold(id, "operator-x"); err != nil {
		t.Fatalf("ApproveHold: %v", err)
	}

	got := <-held
	var limited *ConcurrencyLimitedError
	if !errors.As(got.err, &limited) {
		t.Fatalf("Dispatch after an approval that cannot reacquire = %v, want *ConcurrencyLimitedError", got.err)
	}
	if calls := h.dialer.upstream("edr").callLog(); len(calls) != 0 {
		t.Fatalf("the approved-but-refused call reached the upstream: %+v", calls)
	}
	rows := h.auditRows()
	if !hasRow(rows, audit.OutcomeAllowed, reasonHoldApproved, "operator-x") {
		t.Fatalf("no 'hold approved' row: the approval was a real decision: %+v", rows)
	}
	if !hasRow(rows, audit.OutcomeDenied, reasonConcurrencyLimited, analyst.Subject) {
		t.Fatalf("no concurrency-limited refusal row after the failed reacquire: %+v", rows)
	}

	// Let the parked read return so the goroutine exits cleanly.
	readCancel()
	<-readDone
}

// (h) forward with edited arguments (design/adr/0070 Decisão 3): the operator
// replaces the body, the backend receives the edit (not the original), and the
// trail carries the distinct 'hold forwarded edited' reason. ActiveIntercepts
// exposes the original plaintext while the call is parked.
func TestHold_ForwardEditedReplacesArgs(t *testing.T) {
	h := newHoldHarness(t, holdOpts{})
	want := Result{Content: json.RawMessage(`{"isolated":true}`)}
	h.setResult("edr", want)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.dispatchAsync(ctx, "edr.isolate_host")
	h.waitPending(1)

	// The live channel sees the original plaintext body while parked.
	active := h.gw.ActiveIntercepts()
	if len(active) != 1 || string(active[0].Args) != `{}` {
		t.Fatalf("ActiveIntercepts = %+v, want the original plaintext args", active)
	}

	id := active[0].ID
	edited := json.RawMessage(`{"host":"h-9"}`)
	if err := h.gw.ForwardHold(id, "operator-x", edited); err != nil {
		t.Fatalf("ForwardHold(edited): %v", err)
	}

	got := <-done
	if got.err != nil {
		t.Fatalf("Dispatch after an edited forward = %v, want the result", got.err)
	}
	calls := h.dialer.upstream("edr").callLog()
	if len(calls) != 1 {
		t.Fatalf("upstream CallTool count = %d, want exactly 1", len(calls))
	}
	if calls[0].args != `{"host":"h-9"}` {
		t.Fatalf("forwarded args = %s, want the operator's edit", calls[0].args)
	}
	rows := h.auditRows()
	if !hasRow(rows, audit.OutcomeAllowed, reasonHoldForwardedEdited, "operator-x") {
		t.Fatalf("no 'hold forwarded edited' row carrying the operator: %+v", rows)
	}
	if hasRow(rows, audit.OutcomeAllowed, reasonHoldApproved, "operator-x") {
		t.Fatalf("an edited forward was recorded as a plain approval: %+v", rows)
	}
}

// (i) a forward whose edit is not valid JSON is refused with
// ErrHoldBadReplacement; the hold stays parked and nothing reaches the
// backend, so the operator can correct the edit and forward again.
func TestHold_ForwardBadReplacementIsRefused(t *testing.T) {
	h := newHoldHarness(t, holdOpts{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.dispatchAsync(ctx, "edr.isolate_host")
	h.waitPending(1)
	id := h.gw.PendingHolds()[0].ID

	if err := h.gw.ForwardHold(id, "operator-x", json.RawMessage(`{not json`)); !errors.Is(err, ErrHoldBadReplacement) {
		t.Fatalf("ForwardHold(bad json) = %v, want ErrHoldBadReplacement", err)
	}
	if n := len(h.gw.PendingHolds()); n != 1 {
		t.Fatalf("pending holds = %d after a refused edit, want the call still parked", n)
	}
	if calls := h.dialer.upstream("edr").callLog(); len(calls) != 0 {
		t.Fatalf("a refused edit reached the upstream: %+v", calls)
	}

	// The oversized edit is refused the same way, without parking a change.
	big := make([]byte, MaxReplacementBytes+1)
	for i := range big {
		big[i] = 'a'
	}
	if err := h.gw.ForwardHold(id, "operator-x", append(append([]byte(`"`), big...), '"')); !errors.Is(err, ErrHoldBadReplacement) {
		t.Fatalf("ForwardHold(oversized) = %v, want ErrHoldBadReplacement", err)
	}

	// Correcting the edit and forwarding succeeds.
	if err := h.gw.ForwardHold(id, "operator-x", json.RawMessage(`{"host":"ok"}`)); err != nil {
		t.Fatalf("ForwardHold(corrected): %v", err)
	}
	got := <-done
	if got.err != nil {
		t.Fatalf("Dispatch after the corrected forward = %v", got.err)
	}
	if calls := h.dialer.upstream("edr").callLog(); len(calls) != 1 || calls[0].args != `{"host":"ok"}` {
		t.Fatalf("forwarded args = %+v, want the corrected edit", calls)
	}
}

// (j) drop is the deny of the interceptor: it refuses the held call, failing
// closed, and nothing reaches the backend.
func TestHold_DropRefusesTheCall(t *testing.T) {
	h := newHoldHarness(t, holdOpts{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.dispatchAsync(ctx, "edr.isolate_host")
	h.waitPending(1)
	id := h.gw.PendingHolds()[0].ID

	if err := h.gw.DropHold(id, "operator-x"); err != nil {
		t.Fatalf("DropHold: %v", err)
	}
	got := <-done
	var denied *HoldDeniedError
	if !errors.As(got.err, &denied) {
		t.Fatalf("Dispatch after a drop = %v, want *HoldDeniedError", got.err)
	}
	if calls := h.dialer.upstream("edr").callLog(); len(calls) != 0 {
		t.Fatalf("a dropped call reached the upstream: %+v", calls)
	}
}

// hasRow reports whether the trail holds a row with this outcome, reason
// and analyst identity.
func hasRow(rows []audit.Record, outcome audit.Outcome, reason, identity string) bool {
	for _, r := range rows {
		if r.Outcome == outcome && r.Reason == reason && r.AnalystIdentity == identity {
			return true
		}
	}
	return false
}
