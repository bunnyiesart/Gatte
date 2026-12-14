package admin_test

import (
	"context"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/internal/audit"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/internal/control"
	controlsqlite "github.com/bunnyiesart/Gatte/internal/control/sqlite"
	"github.com/bunnyiesart/Gatte/internal/holds"
	"github.com/bunnyiesart/Gatte/internal/store"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// fakeHoldReader is a stand-in mirror the service reads the queue from.
type fakeHoldReader struct {
	views []holds.View
	err   error
}

func (f fakeHoldReader) List(context.Context) ([]holds.View, error) { return f.views, f.err }

// TestPendingHolds_MapsEveryFieldAndNeverNil: the queue read maps each
// holds.View into an adminapi.PendingHold, and an empty queue is an empty
// slice, never nil.
func TestPendingHolds_MapsEveryFieldAndNeverNil(t *testing.T) {
	created := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	deadline := created.Add(5 * time.Minute)
	reader := fakeHoldReader{views: []holds.View{{
		ID: "hold-1", Subject: "sub-ana", Tool: "edr.isolate_host", Upstream: "edr",
		ArgsHash: "abc123", Created: created, Deadline: deadline,
	}}}
	svc, err := admin.New(admin.Deps{
		Config: func() (*config.Config, error) { return &config.Config{}, nil },
		Record: func(context.Context, *config.Config, audit.Record) error { return nil },
		Holds:  reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.PendingHolds(context.Background())
	if err != nil {
		t.Fatalf("PendingHolds: %v", err)
	}
	want := adminapi.PendingHold{ID: "hold-1", Subject: "sub-ana", Tool: "edr.isolate_host", Upstream: "edr",
		ArgsHash: "abc123", Created: created, Deadline: deadline}
	if len(got.Holds) != 1 || got.Holds[0] != want {
		t.Fatalf("PendingHolds = %+v, want one mapped hold %+v", got.Holds, want)
	}

	empty, err := admin.New(admin.Deps{
		Config: func() (*config.Config, error) { return &config.Config{}, nil },
		Record: func(context.Context, *config.Config, audit.Record) error { return nil },
		Holds:  fakeHoldReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := empty.PendingHolds(context.Background())
	if err != nil || res.Holds == nil || len(res.Holds) != 0 {
		t.Fatalf("empty queue = %+v, %v; want a non-nil empty slice", res.Holds, err)
	}
}

// TestPendingHolds_NoStoreAnswersInternal: a backend built without a holds
// store answers internal rather than panicking.
func TestPendingHolds_NoStoreAnswersInternal(t *testing.T) {
	svc, err := admin.New(admin.Deps{
		Config: func() (*config.Config, error) { return &config.Config{}, nil },
		Record: func(context.Context, *config.Config, audit.Record) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PendingHolds(context.Background()); code(err) != adminapi.CodeInternal {
		t.Fatalf("PendingHolds with no store = %v, want internal", err)
	}
}

// TestHoldDecision_EmptyIDAndFiledRequest: an empty id is refused before serve
// is rung; a valid one files a hold_approve/hold_deny request naming the hold.
func TestHoldDecision_EmptyIDAndFiledRequest(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := controlsqlite.Migrate(db); err != nil {
		t.Fatal(err)
	}
	ctl := controlsqlite.New(db)
	if err := ctl.RecordProcess(context.Background(), control.Process{PID: 4242, Boot: time.Now(), StartToken: "x"}); err != nil {
		t.Fatal(err)
	}
	// The ring stand-in finishes every filed request applied, like serve's
	// SIGHUP handler, and records what kind and target it saw.
	var filed []control.Request
	svc, err := admin.New(admin.Deps{
		Config:  func() (*config.Config, error) { return &config.Config{}, nil },
		Record:  func(context.Context, *config.Config, audit.Record) error { return nil },
		Control: ctl,
		Ring: func(control.Process) error {
			pending, _ := ctl.Pending(context.Background())
			for _, r := range pending {
				filed = append(filed, r)
				_ = ctl.Finish(context.Background(), r.ID, control.OutcomeApplied, []byte(`{"messages":["ok"]}`), time.Now(), time.Now())
			}
			return nil
		},
		ServeWait: time.Second,
		Holds:     fakeHoldReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveHold(context.Background(), op, "   "); code(err) != adminapi.CodeInvalidArgument {
		t.Fatalf("ApproveHold(empty) = %v, want invalid_argument", err)
	}
	if _, err := svc.DenyHold(context.Background(), op, "hold-9"); err != nil {
		t.Fatalf("DenyHold: %v", err)
	}
	if _, err := svc.ApproveHold(context.Background(), op, "hold-7"); err != nil {
		t.Fatalf("ApproveHold: %v", err)
	}
	if len(filed) != 2 {
		t.Fatalf("filed %d requests, want 2", len(filed))
	}
	if filed[0].Kind != control.KindHoldDeny || filed[0].Target != "hold-9" {
		t.Errorf("first filed = %+v, want hold_deny of hold-9", filed[0])
	}
	if filed[1].Kind != control.KindHoldApprove || filed[1].Target != "hold-7" {
		t.Errorf("second filed = %+v, want hold_approve of hold-7", filed[1])
	}
}
