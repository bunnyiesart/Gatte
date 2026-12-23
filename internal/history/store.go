package history

import (
	"context"
	"time"
)

// Store records calls into the history log. Append is best-effort from the
// gateway's side: it runs AFTER the hot-path audit write, never on the path
// that must audit-first (ADR-0027), so a history write that fails is logged and
// changes nothing the call already decided.
type Store interface {
	Append(ctx context.Context, r Record) error
}

// View is one history row as the gated operator read path returns it, with the
// bodies already opened (decrypted). It carries plaintext and must never leave
// that gated path (the operator loopback socket, like the audit trail).
type View struct {
	ID        int64
	Tool      string
	Upstream  string
	Subject   string
	Arguments []byte
	Result    []byte
	Decision  string
	Requested time.Time
	Completed time.Time
}

// Query pages the history newest-first. Limit bounds the page; a non-positive
// Limit is replaced with a default by the adapter, so a read is never
// unbounded over a table of bodies.
type Query struct {
	Limit int
}

// Reader is the gated operator read path over the history. It is NOT the Store
// port the gateway writes through: only the operator-socket side opens bodies.
type Reader interface {
	Page(ctx context.Context, q Query) ([]View, error)
}
