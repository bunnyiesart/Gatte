package main

// Process-level tests of the hold operator surface (design/adr/0066): a
// running serve takes a hold decision from the operator's row and a SIGHUP,
// and the `hold` command reads the queue straight from the database. The
// fail-safe path -- deciding a hold that is no longer pending -- is the one
// reached here without a parked call; the gateway package drives approval,
// denial and the single audit row of a delivered decision.

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/admin"
	auditsqlite "github.com/bunnyiesart/Gatte/internal/audit/sqlite"
	"github.com/bunnyiesart/Gatte/internal/holds"
	holdssqlite "github.com/bunnyiesart/Gatte/internal/holds/sqlite"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// hasHoldDecisionRow reports whether any audit row reads as a hold decision
// (its reason is the gateway's hold-approved/hold-denied interface string).
// The constants are unexported in internal/gateway, so this matches the text.
func hasHoldDecisionRow(t *testing.T, e *opEnv) bool {
	t.Helper()
	recs, err := auditsqlite.New(e.db).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Reason == "hold approved" || r.Reason == "hold denied" {
			return true
		}
	}
	return false
}

// TestHoldDecision_NotPendingIsRefusedAndWritesNoRow: an approve or deny of an
// id no longer in the live registry -- already decided, expired, or lost to a
// restart -- is refused cleanly as hold_not_pending, and writes NO audit row:
// the blocked Dispatch goroutine is the one writer of the trail, and here none
// woke (finishHoldDecision).
func TestHoldDecision_NotPendingIsRefusedAndWritesNoRow(t *testing.T) {
	rs := startServe(t, nil)
	e := rs.operatorEnv(t)
	svc, err := e.service()
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"approve", "deny"} {
		var res adminapi.ServeRequest
		if sub == "approve" {
			res, err = svc.ApproveHold(context.Background(), alice, "deadbeefdeadbeefdeadbeefdeadbeef")
		} else {
			res, err = svc.DenyHold(context.Background(), alice, "deadbeefdeadbeefdeadbeefdeadbeef")
		}
		if err != nil {
			t.Fatalf("%s a missing hold = %v", sub, err)
		}
		if res.State != adminapi.ServeStateDone || res.Outcome != adminapi.ServeOutcomeRefused || res.Refusal != adminapi.RefusalHoldNotPending {
			t.Fatalf("%s a missing hold = %+v, want refused hold_not_pending", sub, res)
		}
	}
	// Serve wrote no hold-decision row, and no (config reload)/(upstream
	// redial) row either: a hold decision is not one of those.
	if hasHoldDecisionRow(t, e) {
		t.Fatal("a hold decision that delivered nothing still wrote a trail row")
	}
	if rows := rowsOf(t, e, admin.ConfigReload); len(rows) != 0 {
		t.Fatalf("a hold decision wrote a (config reload) row: %q", rows)
	}
}

// TestApproveHold_EmptyIDIsRefusedBeforeServe: an empty id is a bad argument
// the service refuses before anything is filed, so serve is never rung for it.
func TestApproveHold_EmptyIDIsRefusedBeforeServe(t *testing.T) {
	rs := startServe(t, nil)
	e := rs.operatorEnv(t)
	svc, err := e.service()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveHold(context.Background(), alice, "  "); !isCode(err, adminapi.CodeInvalidArgument) {
		t.Fatalf("ApproveHold(\"\") = %v, want invalid_argument", err)
	}
}

// TestCmdHoldList_ReadsTheQueueFromTheDatabase: `hold list` reads pending
// holds straight from the mirror, with no running serve, and an empty queue is
// exit 0 (operational-empty is healthy, like access list).
func TestCmdHoldList_ReadsTheQueueFromTheDatabase(t *testing.T) {
	fx := newServeFixture(t, nil)
	var out, errb bytes.Buffer
	if code := run([]string{"hold", "list", "-config", fx.configPath}, &out, &errb); code != exitOK {
		t.Fatalf("hold list (empty) = %d\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "No sensitive call is awaiting a decision.") {
		t.Fatalf("empty hold list:\n%s", out.String())
	}

	// Seed a pending hold directly in the mirror, then list it.
	db, err := openStore(fx.cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	h := &holds.Hold{ID: "a1b2c3d4e5f600112233445566778899", Subject: "sub-ana", Tool: "edr.isolate_host",
		Upstream: "edr", ArgsHash: "deadbeefcafef00d", Created: now, Deadline: now.Add(4 * time.Minute)}
	if err := holdssqlite.New(db).Insert(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	db.Close()

	out.Reset()
	errb.Reset()
	if code := run([]string{"hold", "list", "-config", fx.configPath}, &out, &errb); code != exitOK {
		t.Fatalf("hold list = %d\n%s%s", code, out.String(), errb.String())
	}
	s := out.String()
	for _, want := range []string{"ID", "ANALYST", "TOOL", "DEADLINE", "sub-ana", "edr.isolate_host", "a1b2c3d4e5f6", "awaiting a decision"} {
		if !strings.Contains(s, want) {
			t.Errorf("hold list output missing %q:\n%s", want, s)
		}
	}
	// -json carries the full id and args hash, never abbreviated.
	out.Reset()
	errb.Reset()
	if code := run([]string{"hold", "list", "-config", fx.configPath, "-json"}, &out, &errb); code != exitOK {
		t.Fatalf("hold list -json = %d\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), h.ID) || !strings.Contains(out.String(), "deadbeefcafef00d") {
		t.Fatalf("hold list -json did not carry the full id and args hash:\n%s", out.String())
	}
}

// TestCmdHoldApprove_NotPendingPrintsAndExitsProblem drives the command: a
// decision serve refuses as not-pending prints "not pending" and exits 1.
func TestCmdHoldApprove_NotPendingPrintsAndExitsProblem(t *testing.T) {
	rs := startServe(t, nil)
	t.Setenv("SUDO_USER", "")
	t.Setenv("USER", "alice")
	cliLoginUIDBefore := cliLoginUID
	cliLoginUID = func() (uint32, bool) { return 0, false }
	defer func() { cliLoginUID = cliLoginUIDBefore }()

	var out, errb bytes.Buffer
	code := run([]string{"hold", "approve", "-config", rs.fx.configPath, "-wait", "20s", "deadbeefdeadbeefdeadbeefdeadbeef"}, &out, &errb)
	if code != exitProblem {
		t.Fatalf("hold approve of a missing hold = %d, want exitProblem\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "not pending") {
		t.Fatalf("stdout did not say not pending:\n%s", out.String())
	}

	// A missing id argument cannot run.
	out.Reset()
	errb.Reset()
	if code := run([]string{"hold", "approve", "-config", rs.fx.configPath}, &out, &errb); code != exitCannotRun {
		t.Fatalf("hold approve with no id = %d, want exitCannotRun", code)
	}
}
