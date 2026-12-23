// Package history is the opt-in, encrypted-at-rest log of calls that flowed
// through the gateway (ADR-0070 Decisão 5): tool, backend, caller, arguments,
// result, timestamps and -- if the call was intercepted -- the decision. It is
// the "Repeater/history" half of the interceptor, the searchable evidence a
// past call is reviewed and replayed from.
//
// It exists only when an operator deliberately turns it on. With it off nothing
// changes: the default keeps no body, only the audit trail's "who called what"
// and the hold mirror's hash (ADR-0066 Decisão 4 intact). Because it RETAINS
// plaintext bodies at rest, every body is sealed with the deploy's key before
// it is written and opened only for the gated operator read path, the store is
// capped by count AND age (pruned on write), and it FAILS CLOSED to off: when
// the key is unusable the store is never built and history stays off -- the
// store never falls back to writing plaintext.
//
// Ports & adapters, like the rest of the project: this package holds the
// domain (Record, the Store and Encryptor ports, Retention) and no SQL or
// crypto; the SQLite adapter lives in internal/history/sqlite and the sealing
// adapter is injected.
package history

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrInvalid is a record that fails Validate.
var ErrInvalid = errors.New("history: invalid record")

// Record is one call that flowed through the gateway, as the history retains
// it (ADR-0070 Decisão 5). Arguments and Result are the PLAINTEXT bodies: the
// store seals them at rest and only the gated operator read path ever opens
// them again. When history is off, no Record is ever built.
type Record struct {
	// Tool, Upstream and Subject identify the call. Domain-neutral names
	// (ADR-0070 Decisão 8): the caller is the Subject, the backend the
	// Upstream, never a SOC-flavoured "analyst".
	Tool     string
	Upstream string
	Subject  string
	// Arguments is the plaintext request body; Result the plaintext result
	// (empty when none was captured). Both may be empty; both are sealed.
	Arguments []byte
	Result    []byte
	// Decision is the interception decision this call carried, if any: "" when
	// it was not intercepted, or an interceptor outcome ("approved",
	// "forwarded edited", "denied", "dropped", "replayed"). Display and filter
	// only -- it never re-authorizes anything.
	Decision string
	// Requested is when the call entered the gateway; Completed when it
	// finished (zero when it did not, e.g. a dropped call).
	Requested time.Time
	Completed time.Time
}

// Validate checks the fields a row cannot be read without. The bodies may be
// empty -- a call with no arguments, or no result captured -- but the identity
// fields and the requested time may not.
func (r Record) Validate() error {
	switch {
	case strings.TrimSpace(r.Tool) == "":
		return fmt.Errorf("%w: tool is required", ErrInvalid)
	case strings.TrimSpace(r.Upstream) == "":
		return fmt.Errorf("%w: upstream is required", ErrInvalid)
	case strings.TrimSpace(r.Subject) == "":
		return fmt.Errorf("%w: subject is required", ErrInvalid)
	case r.Requested.IsZero():
		return fmt.Errorf("%w: requested time is required", ErrInvalid)
	}
	return nil
}

// Encryptor seals a plaintext body for rest and opens it again. The history
// store seals every body before it is written and opens it only for the gated
// operator read path. Its production adapter is backed by the deploy's age key
// (the vault's mechanism, ADR-0053); when that key is not usable the adapter is
// not constructed, so the store is never built and history stays OFF -- the
// store never falls back to writing plaintext (ADR-0070 Decisão 5, fail closed
// to off). Seal of an empty body returns a non-empty ciphertext, so an opened
// body round-trips exactly, including the empty case.
type Encryptor interface {
	Seal(plaintext []byte) (ciphertext []byte, err error)
	Open(ciphertext []byte) (plaintext []byte, err error)
}

// Retention caps the store by count AND age; a write prunes whatever exceeds
// either (ADR-0070 Decisão 5: "podado na escrita"). A non-positive bound on an
// axis means "no cap on that axis"; the config layer requires at least one
// positive bound before the store is built, so history is never unbounded.
type Retention struct {
	MaxCount int
	MaxAge   time.Duration
}
