package admin_test

// Tests for the management side of design/adr/0074: Stop writes the durable
// hold and files the request, Start clears it, and a lifecycle action on a
// non-oci backend is refused with not_managed without touching the hold.

import (
	"context"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/internal/audit"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/internal/control"
	controlsqlite "github.com/bunnyiesart/Gatte/internal/control/sqlite"
	"github.com/bunnyiesart/Gatte/internal/health"
	healthsqlite "github.com/bunnyiesart/Gatte/internal/health/sqlite"
	"github.com/bunnyiesart/Gatte/internal/store"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// newLifecycleService builds a service whose one registered backend has the
// given transport, with a real stop store and a serve stand-in that answers
// every filed request as applied.
func newLifecycleService(t *testing.T, transport string) (*admin.Service, *healthsqlite.Store, *config.Config) {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := controlsqlite.Migrate(db); err != nil {
		t.Fatal(err)
	}
	if err := healthsqlite.Migrate(db); err != nil {
		t.Fatal(err)
	}
	ctl := controlsqlite.New(db)
	stops := healthsqlite.New(db)
	cfg := &config.Config{}
	cfg.OCI.Lifecycle = true
	svc, err := admin.New(admin.Deps{
		Config: func() (*config.Config, error) { return cfg, nil },
		Record: func(context.Context, *config.Config, audit.Record) error { return nil },
		Control: ctl,
		Ring: func(control.Process) error {
			pending, err := ctl.Pending(context.Background())
			for _, r := range pending {
				_ = ctl.Finish(context.Background(), r.ID, control.OutcomeApplied, []byte(`{"recorded":false,"messages":["stand-in"]}`), time.Now(), time.Now())
			}
			return err
		},
		StopStore: stops,
		Upstreams: func(context.Context, *config.Config) ([]adminapi.Upstream, error) {
			return []adminapi.Upstream{{Name: "casemgmt", Transport: transport}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctl.RecordProcess(context.Background(), control.Process{PID: 4242, Boot: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return svc, stops, cfg
}

func TestLifecycle_StopWritesTheHoldAndFilesForOCI(t *testing.T) {
	svc, stops, _ := newLifecycleService(t, adminapi.UpstreamTransportOCI)
	ctx := context.Background()

	res, err := svc.Stop(ctx, op, adminapi.RedialRequest{Upstream: "casemgmt"})
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if res.Kind != adminapi.ServeKindStop || res.Upstream != "casemgmt" || res.Outcome != adminapi.ServeOutcomeApplied {
		t.Fatalf("Stop result = %+v", res)
	}
	held, err := stops.Stops(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := held["casemgmt"]; !ok {
		t.Errorf("no backend_stop row written for casemgmt: %v", held)
	}
}

func TestLifecycle_StartClearsTheHoldForOCI(t *testing.T) {
	svc, stops, _ := newLifecycleService(t, adminapi.UpstreamTransportOCI)
	ctx := context.Background()
	if _, err := stops.SetStop(ctx, health.Stop{Target: "casemgmt", SetBy: "tester", SetAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	res, err := svc.Start(ctx, op, adminapi.RedialRequest{Upstream: "casemgmt"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if res.Kind != adminapi.ServeKindStart || res.Outcome != adminapi.ServeOutcomeApplied {
		t.Fatalf("Start result = %+v", res)
	}
	held, err := stops.Stops(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := held["casemgmt"]; ok {
		t.Errorf("backend_stop row for casemgmt was not cleared: %v", held)
	}
}

func TestLifecycle_RefusesANonOCIBackend(t *testing.T) {
	svc, stops, _ := newLifecycleService(t, "http")
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		call func() (adminapi.ServeRequest, error)
	}{
		{"stop", func() (adminapi.ServeRequest, error) { return svc.Stop(ctx, op, adminapi.RedialRequest{Upstream: "casemgmt"}) }},
		{"start", func() (adminapi.ServeRequest, error) { return svc.Start(ctx, op, adminapi.RedialRequest{Upstream: "casemgmt"}) }},
	} {
		res, err := tc.call()
		if err != nil {
			t.Fatalf("%s of a non-oci backend errored: %v", tc.name, err)
		}
		if res.Outcome != adminapi.ServeOutcomeRefused || res.Refusal != adminapi.RefusalNotManaged {
			t.Errorf("%s of a non-oci backend = %+v, want refused not_managed", tc.name, res)
		}
	}
	// A refusal must never write the hold.
	held, err := stops.Stops(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 0 {
		t.Errorf("a refused lifecycle action wrote a hold: %v", held)
	}
}

// TestLifecycle_RefusedWhenTheOptInIsOff: the deployment opt-out is enforced
// at the API, not only in whoami -- an operator-socket call must not stop a
// backend when [oci] lifecycle is off.
func TestLifecycle_RefusedWhenTheOptInIsOff(t *testing.T) {
	svc, stops, cfg := newLifecycleService(t, adminapi.UpstreamTransportOCI)
	cfg.OCI.Lifecycle = false // the deployment opt-out
	ctx := context.Background()

	if _, err := svc.Stop(ctx, op, adminapi.RedialRequest{Upstream: "casemgmt"}); code(err) != adminapi.CodeFeatureDisabled {
		t.Errorf("Stop with the opt-in off = %v, want feature_disabled", err)
	}
	held, err := stops.Stops(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 0 {
		t.Errorf("a refused stop wrote a hold: %v", held)
	}
}

func TestLifecycle_ValidatesTheRequest(t *testing.T) {
	svc, _, _ := newLifecycleService(t, adminapi.UpstreamTransportOCI)
	ctx := context.Background()
	if _, err := svc.Stop(ctx, op, adminapi.RedialRequest{}); code(err) != adminapi.CodeInvalidArgument {
		t.Errorf("Stop without a name = %v", err)
	}
	if _, err := svc.Stop(ctx, op, adminapi.RedialRequest{Upstream: "nosuch"}); code(err) != adminapi.CodeNotFound {
		t.Errorf("Stop of an unregistered backend = %v", err)
	}
}
