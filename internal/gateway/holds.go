package gateway

// Per-call hold-and-approve (design/adr/0066). A sensitive tool call the
// operator opted in to holding is parked at step 5½ of Dispatch -- after
// the `allowed` record, before the forward -- until an operator approves
// or denies it, the deadline passes, or the caller's context ends. The
// wait is fail-closed: only an approval forwards; silence, a denial, a
// timeout and a cancelled caller all refuse (ADR-0004).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/bunnyiesart/Gatte/internal/access"
	"github.com/bunnyiesart/Gatte/internal/audit"
	"github.com/bunnyiesart/Gatte/internal/holds"
)

// DefaultHoldTimeout is the ceiling an unconfigured hold applies to how
// long one held call waits for an operator (design/adr/0066 Decisão 3).
//
// Five minutes: above the time an attentive operator needs to see and
// decide a short queue, and below the point where the analyst has given up
// and the returned call slot (Decisão 6) has become a problem. An informed
// guess about one fleet, like the two-minute call timeout of ADR-0025;
// whoever is bitten raises the number in the file, and needing to is
// itself the information.
const DefaultHoldTimeout = 5 * time.Minute

// DefaultMaxPendingHoldsPerAnalyst bounds how many sensitive calls one
// analyst may have parked at once (design/adr/0066 Decisão 6). Small on
// purpose: a held call has already returned its ADR-0035 call slot, so the
// pressure a slow operator creates lands on this budget, not on the slots
// that serve the analyst's routine reads.
const DefaultMaxPendingHoldsPerAnalyst = 2

// Reasons ADR-0066 adds to the trail. Declared interface strings, matched
// by a SIEM rule, like the others in endpoint.go.
const (
	reasonHoldApproved = "hold approved"
	// reasonHoldForwardedEdited is an approval that replaced the call's
	// arguments before the forward (design/adr/0070 Decisão 3): a distinct
	// reason so the trail shows the operator edited the act, not merely let it
	// through. The tool, subject and upstream are unchanged -- only the
	// argument body differs -- so the call is the same authorized call.
	reasonHoldForwardedEdited = "hold forwarded edited"
	reasonHoldDenied          = "hold denied"
	reasonHoldTimedOut        = "hold timed out"
	// reasonHoldCanceled is the caller hanging up while held, distinct from a
	// genuine deadline expiry (reasonHoldTimedOut): both fail closed, but a
	// client that gave up and one the operator let run out of time are
	// different facts on the trail.
	reasonHoldCanceled = "hold caller canceled"
	reasonHoldBudget   = "hold budget exhausted"
)

// Sentinels a caller's own error unwraps to (design/adr/0042 item 2). Each
// reveals a fact of the caller's own flow and never the SOC's posture.
var (
	// ErrHoldDenied means an operator saw this held call and refused it.
	ErrHoldDenied = errors.New("gateway: the call was held for approval and denied")
	// ErrHoldTimedOut means no operator decided within the hold deadline,
	// so the call failed closed and may be resent.
	ErrHoldTimedOut = errors.New("gateway: the call was held for approval and expired")
	// ErrHoldBudget means the analyst already has the most sensitive calls
	// held that the operator's budget allows.
	ErrHoldBudget = errors.New("gateway: too many held calls awaiting approval for this analyst")
	// ErrHoldNotFound is ApproveHold/DenyHold on an id that names no
	// pending hold -- already decided, already expired, or never created.
	ErrHoldNotFound = errors.New("gateway: no pending hold with that id")
	// ErrHoldBadReplacement is a forward whose edited arguments are not a
	// well-formed JSON value (design/adr/0070 Decisão 3). The hold is left
	// pending so the operator can correct the edit and forward again; a
	// malformed body never reaches the backend.
	ErrHoldBadReplacement = errors.New("gateway: the edited arguments are not valid JSON")
)

// MaxReplacementBytes caps the edited argument body a forward may carry
// (design/adr/0070 Decisão 3). It bounds what the operator can push through a
// held call; it is not a security boundary (the tool and subject are fixed),
// only a guard against an accidental or hostile oversized body on the
// loopback channel. Generous, because tool arguments can legitimately be
// large, and the loopback channel's own body limit applies on top.
const MaxReplacementBytes = 1 << 20

// HoldDeniedError is a held call an operator refused. The call did not
// leave this process.
type HoldDeniedError struct {
	// Tool is the namespaced name the caller called.
	Tool string
}

func (e *HoldDeniedError) Error() string {
	return fmt.Sprintf("gateway: call %q was held for approval and denied", e.Tool)
}

func (e *HoldDeniedError) Unwrap() error { return ErrHoldDenied }

// HoldTimedOutError is a held call no operator decided within the deadline.
// It failed closed and may be resent unchanged.
type HoldTimedOutError struct {
	Tool string
	// Limit is the hold deadline, from the operator's file.
	Limit time.Duration
}

func (e *HoldTimedOutError) Error() string {
	return fmt.Sprintf("gateway: call %q was held for approval and expired after %s; it may be resent", e.Tool, e.Limit)
}

func (e *HoldTimedOutError) Unwrap() error { return ErrHoldTimedOut }

// HoldBudgetError is a sensitive call refused because the analyst already
// holds Limit calls awaiting approval (design/adr/0066 Decisão 6). The
// limit is the operator's; the count is the caller's own.
type HoldBudgetError struct {
	Limit int
}

func (e *HoldBudgetError) Error() string {
	return fmt.Sprintf("%v (limit %d)", ErrHoldBudget, e.Limit)
}

func (e *HoldBudgetError) Unwrap() error { return ErrHoldBudget }

// hold parks a sensitive, opted-in call and blocks until it is resolved.
//
// It returns a nil error only on approval, with reacquire being the
// release for the call slot it took back before the forward -- Dispatch
// defers it, so the slot is held until the call, the result check and the
// scrub are done, the same lifetime the step-4 slot has. Every refusal
// path returns a typed error and a no-op reacquire; the caller returns it
// without forwarding.
//
// release is the step-4 slot's release. hold calls it on entering the wait
// so a parked call stops counting against the ADR-0035 cap (Decisão 6); it
// is idempotent, so Dispatch's own deferred release becomes a no-op.
//
// forward is the argument body the caller must forward on approval: the
// original args, or the operator's edited body when the call was forwarded
// edited (design/adr/0070 Decisão 3). It is meaningful only when err is nil;
// every refusal path returns nil args.
func (g *Gateway) hold(ctx context.Context, c Caller, tool, upstream string, args json.RawMessage, release func()) (forward json.RawMessage, reacquire func(), err error) {
	noop := func() {}
	sub := c.Identity.Subject
	now := g.now()
	h, err := g.holds.Create(sub, tool, upstream, hashArgs(args), args, now, now.Add(g.holdTimeout))
	if err != nil {
		// Budget exhausted (Decisão 6): refuse and annotate the allowed
		// row, the two-rows idiom of ADR-0012.
		g.auditRefusal(ctx, c, tool, upstream, reasonHoldBudget)
		return nil, noop, &HoldBudgetError{Limit: g.holds.Max()}
	}
	// This goroutine owns the hold: free its budget on every exit below.
	defer g.holds.Remove(h.ID)
	g.mirrorHoldInsert(ctx, h)

	// Hand the call slot back while waiting, and count against the hold
	// budget instead (Decisão 6).
	release()

	select {
	case res := <-h.Wait():
		if !res.Approved {
			// The operator's identity is on the row -- "who denied this
			// act" (Decisão 5) -- and it annotates the allowed row.
			g.auditHoldDecision(ctx, res.Operator, tool, upstream, audit.OutcomeDenied, reasonHoldDenied)
			g.mirrorHoldState(ctx, h.ID, holds.StateDenied)
			return nil, noop, &HoldDeniedError{Tool: tool}
		}
		// Approved: the operator's decision is a row carrying their
		// identity, and then the call is cleared to forward. An edit
		// replaces only the argument body; the tool, subject and upstream
		// are the same authorized call, so what was authorized still is
		// (design/adr/0070 Decisão 3).
		forward, reason := args, reasonHoldApproved
		if res.Replace {
			forward, reason = res.Args, reasonHoldForwardedEdited
		}
		g.auditHoldDecision(ctx, res.Operator, tool, upstream, audit.OutcomeAllowed, reason)
		g.mirrorHoldDelete(ctx, h.ID)
		release2, ok := g.slots.acquire(sub)
		if !ok {
			g.auditRefusal(ctx, c, tool, upstream, reasonConcurrencyLimited)
			return nil, noop, &ConcurrencyLimitedError{Limit: g.slots.max}
		}
		return forward, release2, nil
	case <-g.after(g.holdTimeout):
		// No operator decided in time. Fail closed (Decisão 3), attributed
		// to the analyst whose allowed row this annotates.
		g.auditRefusal(ctx, c, tool, upstream, reasonHoldTimedOut)
		g.mirrorHoldState(ctx, h.ID, holds.StateExpired)
		return nil, noop, &HoldTimedOutError{Tool: tool, Limit: g.holdTimeout}
	case <-ctx.Done():
		// The caller hung up while held: no one is left to forward to, so
		// this is a refusal, not a forward. The hold is gone (defer
		// Remove); drop its mirror row too.
		g.auditRefusal(ctx, c, tool, upstream, reasonHoldCanceled)
		g.mirrorHoldDelete(ctx, h.ID)
		return nil, noop, ctx.Err()
	}
}

// PendingHolds is the live queue of parked sensitive calls, for the
// operator surface (design/adr/0066 Decisão 4). The in-memory registry is
// authoritative for it, not the mirror table.
func (g *Gateway) PendingHolds() []holds.View { return g.holds.List() }

// ActiveIntercepts is the live set of parked calls WITH their plaintext
// argument bodies, for the loopback intercept channel an operator inspects
// and modifies a held call over (design/adr/0070 Decisão 2). The bodies are
// read from the in-memory registry and never from a store; a caller forwards
// them over the loopback channel and never persists them.
func (g *Gateway) ActiveIntercepts() []holds.Active { return g.holds.Active() }

// ApproveHold clears the held call named by id to forward unchanged,
// attributing the decision to operator. It returns ErrHoldNotFound when id
// names no pending hold. The audit row is written by the blocked Dispatch
// goroutine, so there is one writer of the trail.
func (g *Gateway) ApproveHold(id, operator string) error {
	return g.ForwardHold(id, operator, nil)
}

// ForwardHold clears the held call named by id to forward, attributing the
// decision to operator. A non-empty replacement forwards the call with those
// edited arguments in place of the original (design/adr/0070 Decisão 3); nil
// or empty forwards it unchanged. Only the argument body changes -- the tool,
// subject and upstream are fixed by the original call, so the forward is the
// same authorized call, never a wider one. A replacement that is not
// well-formed JSON, or is larger than MaxReplacementBytes, is refused and the
// hold is left pending.
func (g *Gateway) ForwardHold(id, operator string, replacement json.RawMessage) error {
	res := holds.Resolution{Approved: true, Operator: operator}
	if len(replacement) > 0 {
		if len(replacement) > MaxReplacementBytes || !json.Valid(replacement) {
			return ErrHoldBadReplacement
		}
		res.Replace, res.Args = true, replacement
	}
	return g.resolveHold(id, res)
}

// DropHold refuses the held call named by id, attributing the decision to
// operator: the fail-closed drop of the interceptor, the same refusal as a
// denial (design/adr/0070 Decisão 3). It returns ErrHoldNotFound when id
// names no pending hold.
func (g *Gateway) DropHold(id, operator string) error { return g.DenyHold(id, operator) }

// DenyHold refuses the held call named by id, attributing the decision to
// operator. It returns ErrHoldNotFound when id names no pending hold.
func (g *Gateway) DenyHold(id, operator string) error {
	return g.resolveHold(id, holds.Resolution{Approved: false, Operator: operator})
}

func (g *Gateway) resolveHold(id string, res holds.Resolution) error {
	if _, ok := g.holds.Resolve(id, res); !ok {
		return ErrHoldNotFound
	}
	return nil
}

// auditHoldDecision writes the operator-attributed row of a hold decision:
// AnalystIdentity is the operator, so "who let this act out / who denied
// it" is answerable from the trail (design/adr/0066 Decisão 5). Detached
// from the caller's context, like auditRefusal, so a client that hangs up
// does not take the record with it.
func (g *Gateway) auditHoldDecision(ctx context.Context, operator, tool, upstream string, outcome audit.Outcome, reason string) {
	writeCtx, cancel := auditWriteCtx(ctx)
	defer cancel()
	opCaller := Caller{Identity: access.Identity{Subject: operator}}
	if err := g.record(writeCtx, opCaller, tool, upstream, outcome, reason); err != nil {
		g.log.ErrorContext(ctx, "gateway: hold decision was not audited",
			slog.String("tool", tool), slog.String("reason", reason), slog.String("detail", err.Error()))
	}
}

// The mirror is best-effort and nil-safe: a failed write is logged and the
// in-memory registry, which is authoritative, is untouched -- the same
// treatment a health State write gets.
func (g *Gateway) mirrorHoldInsert(ctx context.Context, h *holds.Hold) {
	if g.holdsStore == nil {
		return
	}
	writeCtx, cancel := auditWriteCtx(ctx)
	defer cancel()
	if err := g.holdsStore.Insert(writeCtx, h); err != nil {
		g.log.ErrorContext(ctx, "gateway: hold mirror insert failed",
			slog.String("id", h.ID), slog.String("detail", err.Error()))
	}
}

func (g *Gateway) mirrorHoldState(ctx context.Context, id, state string) {
	if g.holdsStore == nil {
		return
	}
	writeCtx, cancel := auditWriteCtx(ctx)
	defer cancel()
	if err := g.holdsStore.SetState(writeCtx, id, state); err != nil {
		g.log.ErrorContext(ctx, "gateway: hold mirror state update failed",
			slog.String("id", id), slog.String("state", state), slog.String("detail", err.Error()))
	}
}

func (g *Gateway) mirrorHoldDelete(ctx context.Context, id string) {
	if g.holdsStore == nil {
		return
	}
	writeCtx, cancel := auditWriteCtx(ctx)
	defer cancel()
	if err := g.holdsStore.Delete(writeCtx, id); err != nil {
		g.log.ErrorContext(ctx, "gateway: hold mirror delete failed",
			slog.String("id", id), slog.String("detail", err.Error()))
	}
}

// hashArgs is the hex SHA-256 of the call arguments. The hold mirror keeps
// this, never the plaintext body: an acts-tool's arguments carry IOCs and
// case data, and the trail already keeps no body (design/adr/0066).
func hashArgs(args json.RawMessage) string {
	sum := sha256.Sum256(args)
	return hex.EncodeToString(sum[:])
}
