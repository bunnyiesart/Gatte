package gatteweb

// Holds: the queue of sensitive calls parked for a decision (design/adr/0066),
// as a top-nav tab. When the gateway's loopback intercept channel is on
// (FeatureIntercept, design/adr/0070) the tab becomes the interceptor: each
// parked call shows its plaintext arguments in an editable box, and the
// operator forwards it (as is or edited) or drops it. With the channel off it
// is the original queue: the hash of the arguments, and Approve / Deny over the
// serve-control path.
//
// It is a pure adminapi client, like every other page, and holds no rule of
// its own (gatteweb.go doctrine).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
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
			mux.HandleFunc("POST /holds/{id}/forward", f.holdForward)
			mux.HandleFunc("POST /holds/{id}/drop", f.holdDrop)
		},
	})
}

// holdsData is the Holds page.
type holdsData struct {
	// Holds is the hash-only queue, shown when the interceptor channel is off.
	Holds []holdView
	// Intercepts is the live queue with plaintext arguments, shown when the
	// interceptor channel is on (CanIntercept).
	Intercepts []interceptView
	// CanDecide is the backend listing both FeatureHolds and
	// FeatureServeControl: the console can approve or deny over the control
	// path. Without it the hash view draws no buttons and points at the CLI.
	CanDecide bool
	// CanIntercept is the backend listing FeatureIntercept: the live channel
	// is reachable, so the page shows arguments and offers forward/drop.
	CanIntercept bool
}

// holdView is one pending hold with its deadline rendered for the row.
type holdView struct {
	adminapi.PendingHold
	Expires string
	Soon    bool
}

// interceptView is one active intercept with its arguments pretty-printed for
// the editable box, and its deadline rendered.
type interceptView struct {
	adminapi.Intercept
	// Args is the argument body, pretty-printed for editing.
	Args    string
	Expires string
	Soon    bool
}

func (f *Front) holdsPage(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	canIntercept := f.feature(r.Context(), adminapi.FeatureIntercept)
	canDecide := f.feature(r.Context(), adminapi.FeatureHolds) && f.feature(r.Context(), adminapi.FeatureServeControl)
	d := holdsData{CanDecide: canDecide, CanIntercept: canIntercept}

	if canIntercept {
		// The live channel: show the arguments and offer forward/drop.
		list, err := f.op.Intercepts(r.Context())
		for _, it := range list.Intercepts {
			d.Intercepts = append(d.Intercepts, interceptView{
				Intercept: it, Args: prettyJSON(it.Args),
				Expires: expiresIn(it.Deadline, now), Soon: !it.Deadline.After(now.Add(time.Minute)),
			})
		}
		f.render(w, r, "holds", "Holds", page{Data: d, Error: errText(err)})
		return
	}

	// The channel is off: the hash-only queue with approve/deny.
	list, err := f.op.PendingHolds(r.Context())
	for _, h := range list.Holds {
		d.Holds = append(d.Holds, holdView{PendingHold: h, Expires: expiresIn(h.Deadline, now), Soon: !h.Deadline.After(now.Add(time.Minute))})
	}
	f.render(w, r, "holds", "Holds", page{Data: d, Error: errText(err)})
}

// prettyJSON indents a JSON argument body for the editable box. A body that
// does not parse is shown as it is, so nothing is hidden from the operator.
func prettyJSON(raw json.RawMessage) string {
	var out []byte
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return string(raw)
	}
	return string(out)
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

// holdDecides reports whether this console can approve/deny holds over the
// control path, and answers 404 when it cannot.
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
	res, err := f.op.ApproveHold(r.Context(), r.PathValue("id"))
	f.showResult(w, r, "holds", "Approve the held call", "/holds", f.serveResult(res, err))
}

func (f *Front) holdDeny(w http.ResponseWriter, r *http.Request) {
	if !f.holdDecides(w, r) {
		return
	}
	res, err := f.op.DenyHold(r.Context(), r.PathValue("id"))
	f.showResult(w, r, "holds", "Deny the held call", "/holds", f.serveResult(res, err))
}

// holdIntercepts reports whether this console can reach the live channel, and
// answers 404 when it cannot (a POST that arrived anyway is not forwarded).
func (f *Front) holdIntercepts(w http.ResponseWriter, r *http.Request) bool {
	ok := f.feature(r.Context(), adminapi.FeatureIntercept)
	if !ok {
		http.NotFound(w, r)
	}
	return ok
}

func (f *Front) holdForward(w http.ResponseWriter, r *http.Request) {
	if !f.holdIntercepts(w, r) {
		return
	}
	// ADR-0070 Decisão 3 has THREE operator actions: forward as is, forward
	// edited, drop. The box is pre-filled with the pretty-printed arguments, so
	// a Forward the operator did not touch must be sent AS IS -- an empty
	// replacement -- not as an edit of the re-indented copy. Only when the box
	// differs from what was shown (args_original, the same bytes) is this an
	// edit, and the gateway re-validates and substitutes the body (the tool,
	// caller and backend stay fixed). The comparison normalises newlines
	// because a browser submits a <textarea> with CRLF while the hidden field
	// keeps LF; JSON never carries a raw CR/LF except as insignificant
	// whitespace, so this only strips submission noise, never a real edit.
	submitted := normalizeNewlines(r.FormValue("args"))
	edited := submitted != normalizeNewlines(r.FormValue("args_original"))
	var replacement json.RawMessage
	done := "Forwarded as is."
	if edited {
		replacement = json.RawMessage(submitted)
		done = "Forwarded with your edits."
	}
	err := f.op.ForwardIntercept(r.Context(), r.PathValue("id"), replacement)
	f.showResult(w, r, "holds", "Forward the held call", "/holds", interceptResult(err, done))
}

// normalizeNewlines folds CRLF and lone CR to LF, so a textarea body a browser
// submitted with CRLF compares equal to the LF-only body the page rendered.
func normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func (f *Front) holdDrop(w http.ResponseWriter, r *http.Request) {
	if !f.holdIntercepts(w, r) {
		return
	}
	err := f.op.DropIntercept(r.Context(), r.PathValue("id"))
	f.showResult(w, r, "holds", "Drop the held call", "/holds", interceptResult(err, "Dropped."))
}

// interceptResult renders a forward or drop: the plain confirmation on
// success, and the backend's own sentence on a refusal (a stale id, an
// invalid edit, or the channel being unreachable).
func interceptResult(err error, done string) result {
	if err != nil {
		text := errText(err)
		return result{Summary: firstLine(text), Output: text}
	}
	return result{OK: true, Summary: done}
}
