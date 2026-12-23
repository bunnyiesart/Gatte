package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/gateway"
	"github.com/bunnyiesart/Gatte/internal/holds"
)

// fakeHolds is the live registry the server reads, recording the last forward
// and drop so a test can assert the id, operator and edited body crossed the
// channel unchanged.
type fakeHolds struct {
	active      []holds.Active
	forwardID   string
	forwardOp   string
	forwardArgs json.RawMessage
	dropID      string
	dropOp      string
	forwardErr  error
	dropErr     error
}

func (f *fakeHolds) ActiveIntercepts() []holds.Active { return f.active }

func (f *fakeHolds) ForwardHold(id, operator string, replacement json.RawMessage) error {
	f.forwardID, f.forwardOp, f.forwardArgs = id, operator, replacement
	return f.forwardErr
}

func (f *fakeHolds) DropHold(id, operator string) error {
	f.dropID, f.dropOp = id, operator
	return f.dropErr
}

// start serves a Server over a loopback socket and returns a client for it.
// ServiceUID is this process's uid, so its own connection is admitted.
func start(t *testing.T, h Holds) *Client {
	t.Helper()
	// A short dir: a UNIX socket path has a tight length limit (~104 bytes on
	// macOS), which t.TempDir's nested test-name path can exceed.
	dir, err := os.MkdirTemp("", "ic")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := NewServer(Options{Holds: h, ServiceUID: uint32(os.Getuid())})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return NewClient(path)
}

func TestRoundTrip_ListCarriesPlaintext(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	f := &fakeHolds{active: []holds.Active{{
		ID: "id-1", Subject: "sub", Tool: "edr.isolate_host", Upstream: "edr",
		Args: json.RawMessage(`{"host":"h-1"}`), Created: now, Deadline: now.Add(time.Minute),
	}}}
	c := start(t, f)

	got, err := c.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("List len = %d, want 1", len(got))
	}
	if got[0].ID != "id-1" || string(got[0].Args) != `{"host":"h-1"}` {
		t.Fatalf("List[0] = %+v, want the plaintext body", got[0])
	}
}

func TestRoundTrip_ForwardCarriesEditAndOperator(t *testing.T) {
	f := &fakeHolds{}
	c := start(t, f)

	edit := json.RawMessage(`{"host":"edited"}`)
	if err := c.Forward(context.Background(), "id-9", "(operator:alice)", edit); err != nil {
		t.Fatalf("Forward: %v", err)
	}
	if f.forwardID != "id-9" || f.forwardOp != "(operator:alice)" {
		t.Fatalf("server saw id=%q op=%q, want id-9 / (operator:alice)", f.forwardID, f.forwardOp)
	}
	if string(f.forwardArgs) != `{"host":"edited"}` {
		t.Fatalf("server saw replacement %s, want the edit", f.forwardArgs)
	}
}

func TestRoundTrip_ForwardAsIsSendsNoReplacement(t *testing.T) {
	f := &fakeHolds{}
	c := start(t, f)

	if err := c.Forward(context.Background(), "id-1", "(operator:bob)", nil); err != nil {
		t.Fatalf("Forward(as-is): %v", err)
	}
	if len(f.forwardArgs) != 0 {
		t.Fatalf("forward as-is carried a replacement %s, want none", f.forwardArgs)
	}
}

func TestRoundTrip_DropCarriesOperator(t *testing.T) {
	f := &fakeHolds{}
	c := start(t, f)

	if err := c.Drop(context.Background(), "id-3", "(operator:carol)"); err != nil {
		t.Fatalf("Drop: %v", err)
	}
	if f.dropID != "id-3" || f.dropOp != "(operator:carol)" {
		t.Fatalf("server saw id=%q op=%q, want id-3 / (operator:carol)", f.dropID, f.dropOp)
	}
}

func TestRoundTrip_ErrorMapping(t *testing.T) {
	cases := []struct {
		name   string
		srvErr error
		want   error
	}{
		{"not found", gateway.ErrHoldNotFound, ErrNotFound},
		{"bad replacement", gateway.ErrHoldBadReplacement, ErrBadReplacement},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := start(t, &fakeHolds{forwardErr: tc.srvErr})
			err := c.Forward(context.Background(), "id", "(operator:x)", nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Forward = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRoundTrip_UnavailableWhenNoServer(t *testing.T) {
	c := NewClient(filepath.Join(t.TempDir(), "absent.sock"))
	if _, err := c.List(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("List against an absent socket = %v, want ErrUnavailable", err)
	}
}

// TestList_OverCeilingIsRefusedNotTruncated proves the client refuses a List
// answer larger than its read ceiling with an explicit error, rather than
// decoding a silently-truncated (and misleadingly short) array -- the bug a
// backlog of large-argument holds would have triggered.
func TestList_OverCeilingIsRefusedNotTruncated(t *testing.T) {
	old := maxResponse
	maxResponse = 128 // lower the ceiling so a small list exceeds it
	t.Cleanup(func() { maxResponse = old })

	now := time.Unix(100, 0).UTC()
	f := &fakeHolds{active: []holds.Active{{
		ID: "id-1", Subject: "sub", Tool: "edr.isolate_host", Upstream: "edr",
		Args: json.RawMessage(`{"k":"` + strings.Repeat("x", 300) + `"}`), Created: now, Deadline: now.Add(time.Minute),
	}}}
	c := start(t, f)

	_, err := c.List(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("List over the ceiling = %v, want an explicit 'exceeded' error, never a truncated decode", err)
	}
}

// TestRoundTrip_ForwardLargeReplacementIsReadNotCut proves a forward body the
// admin route would accept (above the old relay cap but a replacement the
// gateway still size-checks itself) is READ whole and reaches ForwardHold,
// rather than being cut by the relay's read limit into a generic 500. With the
// old maxBody (MaxReplacementBytes + 16 KiB) this body was truncated; the relay
// now reads it and lets the gateway's own cap decide (design/adr/0070).
func TestRoundTrip_ForwardLargeReplacementIsReadNotCut(t *testing.T) {
	f := &fakeHolds{}
	c := start(t, f)

	// Land the relay body between the old ceiling (MaxReplacementBytes + 16 KiB)
	// and the new one (+128 KiB): padding of MaxReplacementBytes + 64 KiB plus
	// the envelope is cut by the old limit but read whole by the new.
	big := json.RawMessage(`{"pad":"` + strings.Repeat("a", gateway.MaxReplacementBytes+(64<<10)) + `"}`)
	if err := c.Forward(context.Background(), "id-big", "(operator:alice)", big); err != nil {
		t.Fatalf("Forward(large): %v", err)
	}
	if len(f.forwardArgs) != len(big) {
		t.Fatalf("relay forwarded %d bytes, want the whole %d-byte replacement (it was cut, not read)", len(f.forwardArgs), len(big))
	}
}
