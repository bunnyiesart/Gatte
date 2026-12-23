package adminapitest

import (
	"net/http"
	"slices"
	"time"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// The pending-hold queue (design/adr/0066): sensitive calls parked for a
// decision. A decision removes the hold and answers a done ServeRequest, as
// the real serve-control path does; deciding an id no longer in the queue
// answers a refused one (hold_not_pending), the fake of a hold already gone.

func (s *Server) seedHolds() {
	now := base
	s.holds = []adminapi.PendingHold{
		{ID: "a1b2c3d4e5f600112233445566778899", Subject: "sub-ana", Tool: "edr.isolate_host", Upstream: "edr",
			ArgsHash: "sha256:" + "11aa22bb33cc44dd", Created: now.Add(-2 * time.Minute), Deadline: now.Add(3 * time.Minute)},
		{ID: "99887766554433221100ffeeddccbbaa", Subject: "sub-ivan", Tool: "casemgmt.close_case", Upstream: "casemgmt",
			ArgsHash: "sha256:" + "44dd55ee66ff7700", Created: now.Add(-4 * time.Minute), Deadline: now.Add(30 * time.Second)},
	}
}

// DropFeature removes a feature from the fake's whoami, so a test can render a
// console against a backend that does not offer it.
func (s *Server) DropFeature(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.features = slices.DeleteFunc(s.features, func(f string) bool { return f == name })
}

// AddFeature adds a feature to the fake's whoami (idempotent), so a test can
// render a console against a backend that offers one the default seed leaves
// off -- e.g. FeatureIntercept, which turns the Holds tab into the interceptor.
func (s *Server) AddFeature(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.features, name) {
		s.features = append(s.features, name)
	}
}

func (s *Server) pendingHolds(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, http.StatusOK, adminapi.PendingHolds{Holds: slices.Clone(s.holds)})
}

func (s *Server) approveHold(w http.ResponseWriter, r *http.Request) { s.decideHold(w, r, true) }
func (s *Server) denyHold(w http.ResponseWriter, r *http.Request)    { s.decideHold(w, r, false) }

func (s *Server) decideHold(w http.ResponseWriter, r *http.Request, approve bool) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	kind, verb := "hold_approve", "Approval"
	if !approve {
		kind, verb = "hold_deny", "Denial"
	}
	s.nextServe++
	now := base.Add(72 * time.Hour)
	sr := adminapi.ServeRequest{ID: s.nextServe, Kind: kind, Upstream: id, RequestedBy: s.operator.Name,
		RequestedAt: now, State: adminapi.ServeStateDone, DoneAt: &now, Messages: []string{}}
	idx := slices.IndexFunc(s.holds, func(h adminapi.PendingHold) bool { return h.ID == id })
	if idx < 0 {
		sr.Outcome = adminapi.ServeOutcomeRefused
		sr.Refusal = adminapi.RefusalHoldNotPending
		sr.Messages = []string{"No hold with that id is still pending: it was already decided, expired, or the gateway restarted. Nothing changed."}
	} else {
		s.holds = slices.Delete(s.holds, idx, idx+1)
		sr.Outcome = adminapi.ServeOutcomeApplied
		sr.Messages = []string{verb + " delivered to the waiting call; the audit trail carries the decision."}
	}
	s.serveReqs[sr.ID] = sr
	writeJSON(w, http.StatusOK, sr)
}
