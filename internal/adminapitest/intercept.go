package adminapitest

import (
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// The active-intercept channel (design/adr/0070): parked calls served with
// their plaintext argument body, which an operator inspects and may edit
// before forwarding, or drops. A forward or drop removes the intercept and
// answers an empty object, as the real loopback channel does; acting on an id
// no longer active answers not_found, the fake of an intercept already gone.
// The argument body is served but never persisted -- the fake holds it only in
// memory, exactly as the gateway does.

func (s *Server) seedIntercepts() {
	now := base
	s.intercepts = []adminapi.Intercept{
		{ID: "beadfeed00112233445566778899aabb", Subject: "sub-ana", Tool: "edr.isolate_host", Upstream: "edr",
			Args: json.RawMessage(`{"host":"WIN-204","reason":"triage"}`), Created: now.Add(-1 * time.Minute), Deadline: now.Add(4 * time.Minute)},
		{ID: "0ff1ce00112233445566778899aabbcc", Subject: "sub-ivan", Tool: "casemgmt.close_case", Upstream: "casemgmt",
			Args: json.RawMessage(`{"case_id":"C-7781"}`), Created: now.Add(-3 * time.Minute), Deadline: now.Add(90 * time.Second)},
	}
}

func (s *Server) listIntercepts(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, http.StatusOK, adminapi.Intercepts{Intercepts: slices.Clone(s.intercepts)})
}

func (s *Server) forwardIntercept(w http.ResponseWriter, r *http.Request) {
	var req adminapi.ForwardInterceptRequest
	// The body is optional (forward unchanged); only reject one that is present
	// and malformed, matching the real route's invalid_argument.
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	if len(req.Replacement) > 0 && !json.Valid(req.Replacement) {
		writeErr(w, adminapi.NewError(adminapi.CodeInvalidArgument,
			"the edited arguments are not valid JSON; the call stays parked").With("field", "replacement"))
		return
	}
	s.mu.Lock()
	s.lastForwardReplacement = append([]byte(nil), req.Replacement...)
	s.lastForwardEdited = len(req.Replacement) > 0
	s.mu.Unlock()
	s.decideIntercept(w, r)
}

// LastForward reports the replacement the most recent forward carried: its
// bytes (nil for a forward-as-is) and whether it was an edit. A test asserts
// the console sends an edit ONLY when the operator changed the arguments
// (design/adr/0070 Decisão 3).
func (s *Server) LastForward() (replacement []byte, edited bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastForwardReplacement, s.lastForwardEdited
}

func (s *Server) dropIntercept(w http.ResponseWriter, r *http.Request) { s.decideIntercept(w, r) }

// decideIntercept removes the named intercept and answers the contract's empty
// object; an id no longer active answers not_found.
func (s *Server) decideIntercept(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := slices.IndexFunc(s.intercepts, func(i adminapi.Intercept) bool { return i.ID == id })
	if idx < 0 {
		writeErr(w, adminapi.NewError(adminapi.CodeNotFound,
			"no intercept with that id is still active: it was already decided, expired, or the gateway restarted").With("id", id))
		return
	}
	s.intercepts = slices.Delete(s.intercepts, idx, idx+1)
	writeJSON(w, http.StatusOK, struct{}{})
}
