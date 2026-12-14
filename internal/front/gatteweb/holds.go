package gatteweb

// Holds: the queue of sensitive calls parked for a decision (design/adr/0066),
// as a top-nav tab. It is a pure adminapi client of GET /v1/holds, like every
// other page, and holds no rule of its own (gatteweb.go doctrine).
//
// Reading the queue is an operator read. Deciding a hold reaches the running
// gateway through the serve-control path, so the Approve and Deny forms are
// drawn and their handlers forward only when the backend lists both
// FeatureHolds and FeatureServeControl (CanDecide). A hold decision is core
// operator work, not registry management, so it does NOT gate on
// FeatureConsoleManages -- a read-only-managing console still decides holds.

import (
	"fmt"
	"net/http"
	"time"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

func init() {
	register(Section{
		Nav: NavItem{ID: "holds", Path: "/holds", Label: "Holds", Order: 15},
		Mount: func(mux *http.ServeMux, f *Front) {
			mux.HandleFunc("GET /holds", f.holdsPage)
			mux.HandleFunc("POST /holds/{id}/approve", f.holdApprove)
			mux.HandleFunc("POST /holds/{id}/deny", f.holdDeny)
		},
	})
}

// holdsData is the Holds page.
type holdsData struct {
	Holds []holdView
	// CanDecide is the backend listing both FeatureHolds and
	// FeatureServeControl: the console can reach the serving process to
	// deliver a decision. Without it the page draws no buttons and points at
	// the CLI.
	CanDecide bool
}

// holdView is one pending hold with its deadline rendered for the row. The
// "expires in" is computed server-side so the page needs no script.
type holdView struct {
	adminapi.PendingHold
	// Expires is "in 4m 12s", or "now" once the deadline has passed.
	Expires string
	// Soon colours the row: within a minute of the deadline, or past it.
	Soon bool
}

func (f *Front) holdsPage(w http.ResponseWriter, r *http.Request) {
	list, err := f.op.PendingHolds(r.Context())
	canDecide := f.feature(r.Context(), adminapi.FeatureHolds) && f.feature(r.Context(), adminapi.FeatureServeControl)
	now := time.Now()
	d := holdsData{CanDecide: canDecide}
	for _, h := range list.Holds {
		d.Holds = append(d.Holds, holdView{PendingHold: h, Expires: expiresIn(h.Deadline, now), Soon: !h.Deadline.After(now.Add(time.Minute))})
	}
	f.render(w, r, "holds", "Holds", page{Data: d, Error: errText(err)})
}

// expiresIn renders how long is left before a hold's deadline, as whole
// minutes and seconds. A deadline already passed reads "now": the gateway
// fails the call closed at the deadline, so nothing is left to decide.
func expiresIn(deadline, now time.Time) string {
	rem := deadline.Sub(now)
	if rem <= 0 {
		return "now"
	}
	rem = rem.Round(time.Second)
	m := int(rem / time.Minute)
	s := int((rem % time.Minute) / time.Second)
	if m == 0 {
		return fmt.Sprintf("in %ds", s)
	}
	return fmt.Sprintf("in %dm %ds", m, s)
}

// holdDecides reports whether this console can decide holds, and answers 404
// when it cannot (a POST that arrived anyway is not forwarded). It does NOT
// use managed: a hold decision is operator work, not registry management, so
// it must not require FeatureConsoleManages.
func (f *Front) holdDecides(w http.ResponseWriter, r *http.Request) bool {
	ok := f.feature(r.Context(), adminapi.FeatureHolds) && f.feature(r.Context(), adminapi.FeatureServeControl)
	if !ok {
		http.NotFound(w, r)
	}
	return ok
}

func (f *Front) holdApprove(w http.ResponseWriter, r *http.Request) {
	if !f.holdDecides(w, r) {
		return
	}
	id := r.PathValue("id")
	res, err := f.op.ApproveHold(r.Context(), id)
	f.showResult(w, r, "holds", "Approve the held call", "/holds", f.serveResult(res, err))
}

func (f *Front) holdDeny(w http.ResponseWriter, r *http.Request) {
	if !f.holdDecides(w, r) {
		return
	}
	id := r.PathValue("id")
	res, err := f.op.DenyHold(r.Context(), id)
	f.showResult(w, r, "holds", "Deny the held call", "/holds", f.serveResult(res, err))
}
