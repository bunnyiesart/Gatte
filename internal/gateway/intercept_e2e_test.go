package gateway

// A narrated end-to-end of the interceptor (design/adr/0070) on the REAL
// gateway: an action is parked before egress, an operator inspects its
// plaintext arguments, edits them, and forwards -- and the backend runs the
// EDIT, not what the caller asked for. Run it to watch the flow:
//
//	go test ./internal/gateway/ -run TestInterceptorEndToEnd -v
//
// It drives ActiveIntercepts and ForwardHold, the exact operations the
// loopback channel exposes (the socket itself is round-tripped in
// internal/intercept). It reuses the hold harness, so the call takes the same
// Dispatch path a real analyst call does, minus the OIDC front end.

import (
	"context"
	"encoding/json"
	"testing"
)

func TestInterceptorEndToEnd(t *testing.T) {
	h := newHoldHarness(t, holdOpts{})
	h.setResult("edr", Result{Content: json.RawMessage(`{"isolated":true}`)})

	// 1. An analyst (or a model acting for one) calls a sensitive, held action.
	original := json.RawMessage(`{"host":"prod-db-01"}`)
	t.Logf("STEP 1  analyst calls edr.isolate_host with %s", original)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan dispatchResult, 1)
	go func() {
		res, err := h.gw.Dispatch(ctx, fromAnalyst, "edr.isolate_host", original)
		done <- dispatchResult{res, err}
	}()
	h.waitPending(1)
	t.Log("        the call is PARKED before egress; nothing has reached the backend yet")
	if n := len(h.dialer.upstream("edr").callLog()); n != 0 {
		t.Fatalf("the backend was reached before any decision: %d calls", n)
	}

	// 2. The operator inspects the parked action -- with its plaintext args.
	active := h.gw.ActiveIntercepts()
	if len(active) != 1 {
		t.Fatalf("intercepts = %d, want 1", len(active))
	}
	it := active[0]
	t.Logf("STEP 2  operator inspects it: tool=%s backend=%s args=%s", it.Tool, it.Upstream, it.Args)

	// 3. The operator edits the target and forwards.
	edited := json.RawMessage(`{"host":"lab-sandbox-01"}`)
	t.Logf("STEP 3  operator edits the target and forwards: %s", edited)
	if err := h.gw.ForwardHold(it.ID, "(operator:demo)", edited); err != nil {
		t.Fatalf("operator forward: %v", err)
	}

	// 4. The call returns, and the backend ran the EDITED action.
	got := <-done
	if got.err != nil {
		t.Fatalf("the forwarded call failed: %v", got.err)
	}
	calls := h.dialer.upstream("edr").callLog()
	if len(calls) != 1 {
		t.Fatalf("backend call count = %d, want 1", len(calls))
	}
	t.Logf("STEP 4  the backend ran the EDITED action: %s  (the analyst asked for %s)", calls[0].args, original)
	if calls[0].args != `{"host":"lab-sandbox-01"}` {
		t.Fatalf("backend ran %s, want the operator's edit", calls[0].args)
	}
	t.Log("        done: the operator saw the action, changed it, and let it through -- all on the audit trail")
}
