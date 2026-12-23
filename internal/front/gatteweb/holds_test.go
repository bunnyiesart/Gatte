package gatteweb

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// TestHoldsSection_SelfRegistersAtOrderFifteen: the Holds tab sits between MCP
// Servers / APIs (10) and Users (20), and always lists -- the page itself
// reports when the feature is off.
func TestHoldsSection_SelfRegistersAtOrderFifteen(t *testing.T) {
	var found *Section
	for i := range sections {
		if sections[i].Nav.ID == "holds" {
			found = &sections[i]
			break
		}
	}
	if found == nil {
		t.Fatal("no Section with Nav.ID \"holds\" is registered")
	}
	if found.Nav.Order != 15 || found.Nav.Path != "/holds" || found.Nav.Label != "Holds" {
		t.Fatalf("holds nav = %+v, want Order 15, Path /holds, Label Holds", found.Nav)
	}
	if found.Nav.Show != nil {
		t.Error("the Holds tab must always list; the page reports when the feature is off")
	}
}

// TestHoldsPage_RendersTheQueueWithDecideButtons: the page lists each parked
// call as a <details>, with the analyst, the tool and Approve/Deny forms
// carrying the CSRF token when the console can reach the serving process.
func TestHoldsPage_RendersTheQueueWithDecideButtons(t *testing.T) {
	f := testFront(t)
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/holds", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /holds: %d\n%s", w.Code, w.Body)
	}
	s := w.Body.String()
	for _, want := range []string{
		"<details", "sub-ana", "edr.isolate_host", "expires",
		"/holds/a1b2c3d4e5f600112233445566778899/approve", "/holds/a1b2c3d4e5f600112233445566778899/deny",
		`name="csrf"`, ">Approve<", ">Deny<",
		// ADR-0066 explainer and the args-hash label.
		"Sensitive calls parked for a decision", "Args hash",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the Holds page is missing %q", want)
		}
	}
}

// TestHoldApprove_DeliversToTheBackendAndClearsTheQueue: approving one hold
// posts to the backend, shows the shared serve-result page, and the decided
// hold is gone from the queue.
func TestHoldApprove_DeliversToTheBackendAndClearsTheQueue(t *testing.T) {
	f := testFront(t)
	post := func(path string) string {
		r := httptest.NewRequest("POST", path, nil)
		w := httptest.NewRecorder()
		f.routes().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("POST %s: %d\n%s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	body := post("/holds/a1b2c3d4e5f600112233445566778899/approve")
	if !strings.Contains(body, "delivered") && !strings.Contains(body, "applied") {
		t.Fatalf("the approve result does not read as delivered:\n%s", body)
	}
	// The result page must name a hold decision, not a reload: the answer
	// rides the serve-control path but is not one (design/adr/0066).
	if !strings.Contains(body, "approval of the held call") || strings.Contains(body, "The reload") {
		t.Errorf("the approve result is mislabelled as a reload:\n%s", body)
	}
	// Deciding an id no longer pending reads clearly, with no reload phrasing.
	stale := post("/holds/a1b2c3d4e5f600112233445566778899/approve")
	if strings.Contains(stale, "The reload") || strings.Contains(stale, "stays in force") {
		t.Errorf("a no-longer-pending hold is mislabelled as a reload:\n%s", stale)
	}
	// The decided hold is no longer in the queue; the other one remains.
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/holds", nil))
	s := w.Body.String()
	if strings.Contains(s, "a1b2c3d4e5f600112233445566778899") {
		t.Error("the approved hold is still listed")
	}
	if !strings.Contains(s, "casemgmt.close_case") {
		t.Error("the other pending hold vanished from the queue")
	}

	// Denying the remaining one empties the queue.
	post("/holds/99887766554433221100ffeeddccbbaa/deny")
	w = httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/holds", nil))
	if !strings.Contains(w.Body.String(), "No sensitive call is awaiting a decision.") {
		t.Fatalf("queue not empty after both decided:\n%s", w.Body)
	}
}

// TestHoldDecide_WithoutTheFeatureShows404AndNoButtons: a backend that does
// not list FeatureHolds cannot decide holds from the console -- the page draws
// no buttons and points at the CLI, and a POST is not forwarded (404). The gate
// is NOT FeatureConsoleManages: a hold decision is operator work, not registry
// management.
func TestHoldDecide_WithoutTheFeatureShows404AndNoButtons(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.DropFeature(adminapi.FeatureHolds)

	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/holds", nil))
	s := w.Body.String()
	if strings.Contains(s, ">Approve<") || strings.Contains(s, ">Deny<") {
		t.Error("the page drew decide buttons without the holds feature")
	}
	if !strings.Contains(s, "mcp-gateway hold approve") {
		t.Errorf("the page does not point at the CLI when it cannot decide:\n%s", s)
	}
	w = httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("POST", "/holds/a1b2c3d4e5f600112233445566778899/approve", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("POST approve without the feature = %d, want 404", w.Code)
	}
}

// TestHoldsPage_InterceptorModeShowsArgsAndForwardDrop: with the interceptor
// channel on (FeatureIntercept), the Holds tab becomes the interceptor -- each
// parked call shows its PLAINTEXT arguments in an editable box with Forward and
// Drop, not a hash with Approve/Deny (design/adr/0070).
func TestHoldsPage_InterceptorModeShowsArgsAndForwardDrop(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.AddFeature(adminapi.FeatureIntercept)

	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/holds", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /holds: %d\n%s", w.Code, w.Body)
	}
	s := w.Body.String()
	for _, want := range []string{
		"<details", "sub-ana", "edr.isolate_host",
		`name="args"`, ">Forward<", ">Drop<", `name="csrf"`,
		"/holds/beadfeed00112233445566778899aabb/forward",
		"/holds/0ff1ce00112233445566778899aabbcc/drop",
		// The plaintext argument value is shown in the box (never a hash here).
		"WIN-204",
		// The interceptor explainer, not the hash-queue one.
		"forward the call as is or edited",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the interceptor page is missing %q", want)
		}
	}
	for _, unwanted := range []string{"Args hash", ">Approve<", ">Deny<"} {
		if strings.Contains(s, unwanted) {
			t.Errorf("the interceptor page still shows the hash-queue element %q", unwanted)
		}
	}
}

// TestHoldForwardAsIs_SendsNoReplacementAndDrop: a Forward the operator did NOT
// edit (the box still equals what was shown) reaches the backend AS IS -- an
// empty replacement, never the re-indented copy (design/adr/0070 Decisão 3) --
// and a drop refuses the other; the queue then empties.
func TestHoldForwardAsIs_SendsNoReplacementAndDrop(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.AddFeature(adminapi.FeatureIntercept)

	// The box is pre-filled with the pretty-printed arguments; an untouched
	// Forward submits that exact body back as args == args_original.
	edrBox := prettyJSON(json.RawMessage(`{"host":"WIN-204","reason":"triage"}`))
	asIs := url.Values{"args": {edrBox}, "args_original": {edrBox}}
	if body := postForm(t, f, "/holds/beadfeed00112233445566778899aabb/forward", asIs); !strings.Contains(body, "Forwarded as is.") {
		t.Fatalf("an untouched forward did not read as forwarded as is:\n%s", body)
	}
	if repl, edited := c.Server.LastForward(); edited || len(repl) != 0 {
		t.Errorf("an untouched forward sent a replacement (edited=%v, bytes=%q); it must forward as is", edited, repl)
	}

	// It left the queue; the other call remains.
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/holds", nil))
	s := w.Body.String()
	if strings.Contains(s, "beadfeed00112233445566778899aabb") {
		t.Error("the forwarded intercept is still listed")
	}
	if !strings.Contains(s, "casemgmt.close_case") {
		t.Error("the other active intercept vanished")
	}

	// Drop the remaining one; the queue is then empty.
	if body := postForm(t, f, "/holds/0ff1ce00112233445566778899aabbcc/drop", url.Values{}); !strings.Contains(body, "Dropped.") {
		t.Fatalf("the drop result does not read as dropped:\n%s", body)
	}
	w = httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/holds", nil))
	if !strings.Contains(w.Body.String(), "No sensitive call is awaiting a decision.") {
		t.Fatalf("queue not empty after forward+drop:\n%s", w.Body)
	}
}

// TestHoldForwardEdited_CarriesTheOperatorsBytes: a Forward whose box was
// CHANGED is an edit -- the replacement carries the operator's exact submitted
// bytes (not a canonicalised copy), and the result says so (design/adr/0070).
func TestHoldForwardEdited_CarriesTheOperatorsBytes(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.AddFeature(adminapi.FeatureIntercept)

	original := prettyJSON(json.RawMessage(`{"host":"WIN-204","reason":"triage"}`))
	editedBody := `{"host":"WIN-204","reason":"triage","note":"reviewed-by-operator"}`
	edit := url.Values{"args": {editedBody}, "args_original": {original}}
	if body := postForm(t, f, "/holds/beadfeed00112233445566778899aabb/forward", edit); !strings.Contains(body, "Forwarded with your edits.") {
		t.Fatalf("an edited forward did not read as edited:\n%s", body)
	}
	repl, edited := c.Server.LastForward()
	if !edited || string(repl) != editedBody {
		t.Errorf("an edited forward sent (edited=%v, bytes=%q), want the operator's exact bytes %q", edited, repl, editedBody)
	}
}

// TestHoldForwardAsIs_ToleratesBrowserCRLF: a browser submits a <textarea>
// with CRLF line endings while the hidden args_original keeps LF, so a Forward
// the operator did NOT touch arrives with CRLF-vs-LF differences only. It must
// still be classified as-is (an empty replacement), which is exactly what the
// newline normalisation in holdForward buys. Without it, every untouched
// forward of a multi-line body would be mis-audited as an edit.
func TestHoldForwardAsIs_ToleratesBrowserCRLF(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.AddFeature(adminapi.FeatureIntercept)

	lf := prettyJSON(json.RawMessage(`{"host":"WIN-204","reason":"triage"}`)) // multi-line, LF
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")                              // what a browser submits
	form := url.Values{"args": {crlf}, "args_original": {lf}}
	if body := postForm(t, f, "/holds/beadfeed00112233445566778899aabb/forward", form); !strings.Contains(body, "Forwarded as is.") {
		t.Fatalf("a CRLF-only difference was not treated as an untouched forward:\n%s", body)
	}
	if repl, edited := c.Server.LastForward(); edited || len(repl) != 0 {
		t.Errorf("a CRLF-only forward sent a replacement (edited=%v, bytes=%q); it must forward as is", edited, repl)
	}
}

// TestNormalizeNewlines folds CRLF and lone CR to LF, and leaves LF-only text
// unchanged.
func TestNormalizeNewlines(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"a\r\nb", "a\nb"},
		{"a\rb", "a\nb"},
		{"a\nb", "a\nb"},
		{"a\r\nb\rc\nd", "a\nb\nc\nd"},
		{"plain", "plain"},
	} {
		if got := normalizeNewlines(c.in); got != c.want {
			t.Errorf("normalizeNewlines(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestHoldInterceptWithoutTheFeature_404: without FeatureIntercept the console
// cannot reach the live channel, so a forward/drop POST is not forwarded (404)
// -- the fail-closed gate matching holdForward/holdDrop's holdIntercepts check.
func TestHoldInterceptWithoutTheFeature_404(t *testing.T) {
	f := testFront(t) // default seed: FeatureIntercept off
	for _, path := range []string{
		"/holds/beadfeed00112233445566778899aabb/forward",
		"/holds/beadfeed00112233445566778899aabb/drop",
	} {
		w := httptest.NewRecorder()
		f.routes().ServeHTTP(w, httptest.NewRequest("POST", path, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("POST %s without the feature = %d, want 404", path, w.Code)
		}
	}
}

// TestExpiresIn renders the time left before a deadline, and reads "now" once
// it has passed (the gateway fails the call closed at the deadline).
func TestExpiresIn(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	for _, c := range []struct {
		deadline time.Time
		want     string
	}{
		{now.Add(4*time.Minute + 12*time.Second), "in 4m 12s"},
		{now.Add(45 * time.Second), "in 45s"},
		{now, "now"},
		{now.Add(-time.Minute), "now"},
	} {
		if got := expiresIn(c.deadline, now); got != c.want {
			t.Errorf("expiresIn(%s) = %q, want %q", c.deadline.Sub(now), got, c.want)
		}
	}
}
