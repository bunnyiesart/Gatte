package holds

import "context"

// Store is the durable mirror of the pending-hold registry (ADR-0066
// Decisão 4): operational state an operator reads offline, never the
// evidence trail. The in-memory Registry is authoritative for the blocking
// wait and for the live `hold list`; this only reflects it so a row
// survives in a file an operator can inspect.
//
// Every method is best-effort from the gateway's side: a mirror write that
// fails is logged and changes nothing the Registry decided, the same way a
// health State write does. No method carries the plaintext arguments -- a
// hold records only ArgsHash.
type Store interface {
	// Insert records a newly created pending hold.
	Insert(ctx context.Context, h *Hold) error
	// SetState marks a hold resolved: "approved", "denied" or "expired".
	SetState(ctx context.Context, id, state string) error
	// Delete removes a hold's row.
	Delete(ctx context.Context, id string) error
}

// Hold states as the mirror records them.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateDenied   = "denied"
	StateExpired  = "expired"
)
