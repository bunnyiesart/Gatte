// Package intercept is the live loopback channel of ADR-0070: the only path
// by which an operator reads a held call's plaintext arguments and forwards
// it (as is or edited) or drops it.
//
// # Why a channel of its own
//
// A held call waits in the serve process's memory (internal/holds), and its
// plaintext argument body lives there and nowhere else (ADR-0070 Decisão 2):
// never in SQLite, never on the volume. The management API and serve are
// separate processes that otherwise speak only through the shared database
// and a SIGHUP doorbell (ADR-0044), and neither may carry plaintext. So the
// body is served by the process that holds it, serve, over a loopback UNIX
// socket gated exactly like the operator socket (ADR-0011/0036/0040): the
// plaintext crosses only this in-memory socket, never disk.
//
// The bodyless decision -- approve, deny -- still travels the SIGHUP control
// path (ADR-0044). This channel is for what that path cannot carry without
// breaking the privacy invariant: the body, to inspect and to edit.
package intercept

import (
	"encoding/json"
	"errors"
	"time"
)

// Errors a client surfaces and a server maps its statuses to. They mirror the
// gateway's hold outcomes without importing them across the wire.
var (
	// ErrNotFound is a forward or drop naming an id that is no longer parked:
	// already decided, expired, or the gateway restarted. Nothing changed.
	ErrNotFound = errors.New("intercept: no active intercept with that id")
	// ErrBadReplacement is a forward whose edited arguments are not valid
	// JSON, or are too large. The call was not forwarded and stays parked.
	ErrBadReplacement = errors.New("intercept: the edited arguments are not valid JSON")
	// ErrUnavailable is the channel not answering: serve is not running, the
	// interceptor is off, or the socket is unreachable.
	ErrUnavailable = errors.New("intercept: the interceptor channel is unavailable")
)

// Intercept is one parked call with its plaintext argument body, as the
// channel serves it. Args is the body an operator inspects and may edit; it
// is held only in memory and transits only this loopback channel.
type Intercept struct {
	ID       string          `json:"id"`
	Subject  string          `json:"subject"`
	Tool     string          `json:"tool"`
	Upstream string          `json:"upstream"`
	Args     json.RawMessage `json:"args"`
	Created  time.Time       `json:"created"`
	Deadline time.Time       `json:"deadline"`
}

// listResponse is the GET /intercepts body. The list is never nil, so an
// empty queue is an empty array rather than a missing field.
type listResponse struct {
	Intercepts []Intercept `json:"intercepts"`
}

// forwardRequest is the POST /intercepts/{id}/forward body. Operator is the
// identity the trail attributes the decision to (the socket's access gating
// is what makes the name trustworthy, the same model the control table uses,
// ADR-0044). Replacement, when present, is the edited argument body; absent,
// the call is forwarded unchanged.
type forwardRequest struct {
	Operator    string          `json:"operator"`
	Replacement json.RawMessage `json:"replacement,omitempty"`
}

// dropRequest is the POST /intercepts/{id}/drop body.
type dropRequest struct {
	Operator string `json:"operator"`
}

// errorBody is the JSON an error status carries: a code the client maps back
// to a sentinel, and a human message.
type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error codes on the wire.
const (
	codeNotFound       = "not_found"
	codeBadReplacement = "bad_replacement"
	codeBadRequest     = "bad_request"
	codeForbidden      = "forbidden"
)
