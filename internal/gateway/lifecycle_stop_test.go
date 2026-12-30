package gateway

// Tests for the gateway half of design/adr/0074: a stopped oci backend stays
// stopped against the ADR-0024 auto-redial, at boot, and when the hold table
// cannot be read (fail-safe). The property under test is not "a stop closes
// the container" -- redial does that too -- but that the backend does NOT come
// back on its own afterwards, which is the hole a bare stop would open.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/health"
)

// fakeStop is a stop-hold reader a test controls: the rows it returns and,
// for the fail-safe test, an error it fails with.
type fakeStop struct {
	rows map[string]health.Stop
	err  error
}

func (f *fakeStop) Stops(context.Context) (map[string]health.Stop, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.rows, nil
}

func (h *harness) setStop(name string) {
	h.t.Helper()
	if _, err := h.health.SetStop(context.Background(), health.Stop{Target: name, SetBy: "tester", SetAt: time.Now()}); err != nil {
		h.t.Fatalf("SetStop(%q): %v", name, err)
	}
}

// TestStop_RoundClosesALiveBackendAndKeepsItStopped: once the hold is set, the
// first round closes the live container, reports the backend stopped, and does
// NOT dial it again on the next round.
func TestStop_RoundClosesALiveBackendAndKeepsItStopped(t *testing.T) {
	h := newHarness(t, "casemgmt.list_cases")
	h.register("casemgmt")
	h.serve("casemgmt", def("list_cases", "list cases"))
	h.mustConnect()
	if n := h.dialCount("casemgmt"); n != 1 {
		t.Fatalf("precondition: casemgmt dialed %d times, want 1", n)
	}

	h.setStop("casemgmt")
	h.mustReconcile()

	if n := h.dialer.upstream("casemgmt").closeCount(); n != 1 {
		t.Errorf("stopped backend closed %d times, want 1", n)
	}
	if live, cause, known := h.gw.BackendState("casemgmt"); !known || live || cause != health.CauseStopped {
		t.Errorf("BackendState = (live %t, cause %q, known %t), want (false, stopped, true)", live, cause, known)
	}

	// The anti-resurrection core: another round must NOT dial it back.
	h.mustReconcile()
	if n := h.dialCount("casemgmt"); n != 1 {
		t.Errorf("casemgmt dialed %d times, want 1 -- a stopped backend must not be re-dialed", n)
	}
}

// TestStop_BootReReadsTheHold: a stop set before the process starts is honoured
// at boot -- Connect does not dial the held backend, which is the half a
// restart that forgot the hold would revive.
func TestStop_BootReReadsTheHold(t *testing.T) {
	h := newHarness(t, "casemgmt.list_cases")
	h.register("casemgmt")
	h.serve("casemgmt", def("list_cases", "list cases"))
	h.setStop("casemgmt")

	h.mustConnect()

	if n := h.dialCount("casemgmt"); n != 0 {
		t.Errorf("casemgmt dialed %d times at boot, want 0 -- a stopped backend must not be revived by a restart", n)
	}
	if live, cause, known := h.gw.BackendState("casemgmt"); !known || live || cause != health.CauseStopped {
		t.Errorf("BackendState = (live %t, cause %q, known %t), want (false, stopped, true)", live, cause, known)
	}
}

// TestStop_BootReadFailureDialsNothing: if the hold table cannot be read at
// boot there is no prior set to fall back on, so Connect dials nothing rather
// than revive a backend it cannot see is held. The next round recovers.
func TestStop_BootReadFailureDialsNothing(t *testing.T) {
	h := newHarness(t, "casemgmt.list_cases")
	h.register("casemgmt")
	h.serve("casemgmt", def("list_cases", "list cases"))
	h.gw.stop = &fakeStop{err: errors.New("stop table unreadable at boot")}

	h.mustConnect()
	if n := h.dialCount("casemgmt"); n != 0 {
		t.Errorf("casemgmt dialed %d times at boot with an unreadable hold table, want 0 (fail-safe)", n)
	}
}

// TestStop_FailSafeKeepsAHeldBackendStopped: an unreadable hold table keeps the
// backends last read as stopped stopped, the opposite of maintenance's
// fail-open direction.
func TestStop_FailSafeKeepsAHeldBackendStopped(t *testing.T) {
	h := newHarness(t, "casemgmt.list_cases")
	h.register("casemgmt")
	h.serve("casemgmt", def("list_cases", "list cases"))
	h.mustConnect()
	h.setStop("casemgmt")
	h.mustReconcile() // reads the hold once, closes it, remembers the set

	// The table now cannot be read.
	h.gw.stop = &fakeStop{err: errors.New("stop table unreadable")}
	h.mustReconcile()

	if n := h.dialCount("casemgmt"); n != 1 {
		t.Errorf("casemgmt dialed %d times, want 1 -- an unreadable hold must keep a held backend stopped", n)
	}
	if live, cause, _ := h.gw.BackendState("casemgmt"); live || cause != health.CauseStopped {
		t.Errorf("BackendState = (live %t, cause %q), want (false, stopped) under a read failure", live, cause)
	}
}

// TestStop_StartBringsItBack: clearing the hold lets the next round dial the
// backend again.
func TestStop_StartBringsItBack(t *testing.T) {
	h := newHarness(t, "casemgmt.list_cases")
	h.register("casemgmt")
	h.serve("casemgmt", def("list_cases", "list cases"))
	h.mustConnect()
	h.setStop("casemgmt")
	h.mustReconcile()
	if live, _, _ := h.gw.BackendState("casemgmt"); live {
		t.Fatalf("precondition: casemgmt still live after stop")
	}

	if _, err := h.health.ClearStop(context.Background(), "casemgmt"); err != nil {
		t.Fatalf("ClearStop: %v", err)
	}
	h.mustReconcile()

	if n := h.dialCount("casemgmt"); n != 2 {
		t.Errorf("casemgmt dialed %d times, want 2 -- clearing the hold must let it be dialed again", n)
	}
}

// TestStatus_StoppedIsNotCountedAsDown: a stopped backend rides the heartbeat
// as backends_stopped and must not show up in backends_down, or it would trip
// the backends_down>0 alert on an operator's own decision.
func TestStatus_StoppedIsNotCountedAsDown(t *testing.T) {
	h := newHarness(t, "casemgmt.list_cases")
	h.register("casemgmt")
	h.serve("casemgmt", def("list_cases", "list cases"))
	h.mustConnect()
	h.setStop("casemgmt")
	h.mustReconcile()

	st := h.gw.Status()
	if st.BackendsStopped != 1 {
		t.Errorf("BackendsStopped = %d, want 1", st.BackendsStopped)
	}
	if st.BackendsDown != 0 || st.BackendsReconnecting != 0 {
		t.Errorf("down=%d reconnecting=%d, want 0/0 -- a stopped backend is neither", st.BackendsDown, st.BackendsReconnecting)
	}
}
