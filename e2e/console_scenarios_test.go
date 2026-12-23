package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// TestConsole_DefaultWalkthrough logs in to the default (channel-off) console
// and walks the three tabs, asserting each renders the fake's seeded state and
// that a hold decision reaches the backend and clears the queue.
func TestConsole_DefaultWalkthrough(t *testing.T) {
	p := startPreview(t)
	ctx := browse(t, p)

	// 1. Login landed on the console: the header names the operator, and the
	//    servers list shows the seeded backends with their health.
	landing := bodyHTML(t, ctx)
	mustContain(t, "landing", landing, "Operating as", "alice.ops", "casemgmt", "logsearch")

	// 2. Holds (hash-only queue): the arguments are a HASH, never plaintext,
	//    and each parked call carries Approve / Deny.
	holds := clickNav(t, ctx, "Holds")
	mustContain(t, "holds", holds, "Args hash", ">Approve<", ">Deny<", "edr.isolate_host", "casemgmt.close_case")
	if strings.Contains(holds, "WIN-204") {
		t.Error("the hash queue leaked a plaintext argument value (WIN-204)")
	}
	expandDetails(t, ctx) // the hash-queue rows are collapsed; open them to reach the buttons

	// 3. Approve the edr hold: the decision reaches the backend (the result
	//    page confirms it applied), and the queue then holds only the other call.
	approveEDR := `//form[contains(@action,"a1b2c3d4e5f600112233445566778899/approve")]//button`
	submitExpect(t, ctx, approveEDR, "was applied")
	after := clickNav(t, ctx, "Holds")
	if strings.Contains(after, "edr.isolate_host") {
		t.Error("the approved hold is still in the queue")
	}
	mustContain(t, "holds after approve", after, "casemgmt.close_case")

	// 4. Users tab: people and roles render.
	users := clickNav(t, ctx, "Users & Access")
	mustContain(t, "users", users, "ana.lima", "tier1-analyst")

	// 5. Help, from the header button.
	help := clickSelector(t, ctx, "a.help-link")
	mustContain(t, "help", help, "Help")
}

// TestConsole_InterceptorMode logs in to a console whose backend offers the
// interceptor channel, and exercises inspect -> edit -> forward, then drop.
func TestConsole_InterceptorMode(t *testing.T) {
	p := startPreview(t, "GATTE_PREVIEW_FEATURES=intercept")
	ctx := browse(t, p)

	// Holds becomes the interceptor: each parked call shows its PLAINTEXT
	// arguments in an editable box, with Forward / Drop.
	holds := clickNav(t, ctx, "Holds")
	mustContain(t, "interceptor", holds,
		`name="args"`, ">Forward<", ">Drop<", "edr.isolate_host", "WIN-204")

	// Edit the edr call's arguments and forward it: the gateway re-validates
	// and the console reports it forwarded.
	edrArgs := `//form[contains(@action,"beadfeed00112233445566778899aabb/forward")]//textarea[@name="args"]`
	edrForward := `//form[contains(@action,"beadfeed00112233445566778899aabb/forward")]//button`
	setValue(t, ctx, edrArgs, `{"host":"WIN-204","reason":"edited-by-e2e"}`)
	// The box was changed, so the console forwards it as an edit (ADR-0070).
	submitExpect(t, ctx, edrForward, "Forwarded with your edits.")

	// The forwarded call left the queue; drop the remaining one.
	remaining := clickNav(t, ctx, "Holds")
	if strings.Contains(remaining, "edr.isolate_host") {
		t.Error("the forwarded intercept is still active")
	}
	mustContain(t, "interceptor after forward", remaining, "casemgmt.close_case")

	dropCase := `//form[contains(@action,"0ff1ce00112233445566778899aabbcc/drop")]//button`
	submitExpect(t, ctx, dropCase, "Dropped.")

	// Queue empty: the console says so rather than drawing a phantom row.
	empty := clickNav(t, ctx, "Holds")
	mustContain(t, "empty queue", empty, "No sensitive call is awaiting a decision")
}

// submitExpect clicks a form's submit button (a plain string is a chromedp
// Search: plain text, CSS, or XPath) and then polls the body until `want`
// appears — the POST navigates, and Click does not itself wait for the new
// document, so polling the landed page is the race-free way to assert the
// result. It returns the final body.
func submitExpect(t *testing.T, ctx context.Context, xpath, want string) string {
	t.Helper()
	clickCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := chromedp.Do(clickCtx, chromedp.Click(xpath)); err != nil {
		t.Fatalf("click %q: %v", xpath, err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		body := bodyHTML(t, ctx)
		if strings.Contains(body, want) {
			return body
		}
		if time.Now().After(deadline) {
			t.Fatalf("after submitting %q, never saw %q", xpath, want)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// clickSelector clicks a selected element and returns the resulting body.
func clickSelector(t *testing.T, ctx context.Context, sel string) string {
	t.Helper()
	run, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := chromedp.Do(run, chromedp.Click(sel), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("click %q: %v", sel, err)
	}
	return bodyHTML(t, ctx)
}

// setValue sets the value of a selected form control.
func setValue(t *testing.T, ctx context.Context, sel, value string) {
	t.Helper()
	run, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := chromedp.Do(run,
		chromedp.SetValue(sel, value),
	); err != nil {
		t.Fatalf("set value %q: %v", sel, err)
	}
}
