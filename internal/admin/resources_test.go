package admin_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/internal/audit"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/internal/health"
	healthsqlite "github.com/bunnyiesart/Gatte/internal/health/sqlite"
	"github.com/bunnyiesart/Gatte/internal/resource"
	"github.com/bunnyiesart/Gatte/internal/store"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// fakeResourceReader is a resource.StateReader returning a fixed sample map,
// standing in for what serve wrote (design/adr/0072).
type fakeResourceReader struct {
	by      map[string]resource.Usage
	err     error
	history []resource.Sample
}

func (f fakeResourceReader) Usage(context.Context) (map[string]resource.Usage, error) {
	return f.by, f.err
}

func (f fakeResourceReader) History(context.Context, string, time.Time) ([]resource.Sample, error) {
	return f.history, f.err
}

// newResourceHarness builds a service whose registry has one oci backend with
// a measured sample, one oci backend with no sample, and one remote backend.
// serve is reported as running so the samples are shown as current.
func newResourceHarness(t *testing.T, rr resource.StateReader) *admin.Service {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := healthsqlite.Migrate(db); err != nil {
		t.Fatal(err)
	}
	hs := healthsqlite.New(db)
	// A recent round so serveState reads running.
	if err := hs.WriteState(context.Background(), health.Snapshot{
		Serve: &health.ServeStatus{Boot: maintNow.Add(-time.Hour), LastRoundAt: maintNow.Add(-20 * time.Second), RoundInterval: 30 * time.Second},
	}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Database: ":memory:"}
	svc, err := admin.New(admin.Deps{
		Config:     func() (*config.Config, error) { return cfg, nil },
		Health:     hs,
		Resources:  rr,
		ServeGrace: 60 * time.Second,
		Upstreams: func(context.Context, *config.Config) ([]adminapi.Upstream, error) {
			return []adminapi.Upstream{
				{Name: "swiss", Transport: adminapi.UpstreamTransportOCI, Signature: "yes"},
				{Name: "idle", Transport: adminapi.UpstreamTransportOCI, Signature: "yes"},
				{Name: "graylog", Transport: adminapi.UpstreamTransportRemote, Signature: "yes"},
			}, nil
		},
		Record: func(context.Context, *config.Config, audit.Record) error { return nil },
		Now:    func() time.Time { return maintNow },
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestUpstreams_ResourcesByTransport(t *testing.T) {
	rr := fakeResourceReader{by: map[string]resource.Usage{
		"swiss": {Backend: "swiss", Measured: true, CPUPercent: 42, MemUsedBytes: 180 << 20, MemLimitBytes: 512 << 20,
			ImageBytes: 90 << 20, ObservedAt: maintNow.Add(-20 * time.Second)},
	}}
	svc := newResourceHarness(t, rr)
	list, err := svc.Upstreams(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*adminapi.ResourceUsage{}
	for _, u := range list.Upstreams {
		by[u.Name] = u.Resources
	}

	// oci with a measured sample: managed and measured, numbers present.
	swiss := by["swiss"]
	if swiss == nil || !swiss.Managed || !swiss.Measured {
		t.Fatalf("swiss resources = %+v, want managed+measured", swiss)
	}
	if swiss.CPUPercent == nil || *swiss.CPUPercent != 42 || swiss.MemUsedBytes == nil || *swiss.MemUsedBytes != 180<<20 {
		t.Errorf("swiss numbers not carried: %+v", swiss)
	}
	if swiss.DiskTotalBytes == nil || *swiss.DiskTotalBytes != 90<<20 {
		t.Errorf("swiss disk total = %v, want %d", swiss.DiskTotalBytes, uint64(90<<20))
	}

	// oci with no sample: managed, not measured (not running).
	idle := by["idle"]
	if idle == nil || !idle.Managed || idle.Measured || idle.Note == "" {
		t.Errorf("idle resources = %+v, want managed, not measured, with a note", idle)
	}
	if idle.CPUPercent != nil || idle.MemUsedBytes != nil {
		t.Errorf("idle carries numbers for an unmeasured backend: %+v", idle)
	}

	// remote: not managed -- n/a (not Gatte-run).
	gl := by["graylog"]
	if gl == nil || gl.Managed || gl.Measured {
		t.Errorf("graylog resources = %+v, want not managed", gl)
	}
}

// TestUpstreams_ResourcesStaleWhenServeNotReporting: a sample serve is no
// longer keeping current is not shown as live.
func TestUpstreams_ResourcesStaleWhenServeNotReporting(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := healthsqlite.Migrate(db); err != nil {
		t.Fatal(err)
	}
	hs := healthsqlite.New(db)
	// A round three minutes old: past twice the 30 s interval plus the grace.
	if err := hs.WriteState(context.Background(), health.Snapshot{
		Serve: &health.ServeStatus{Boot: maintNow.Add(-time.Hour), LastRoundAt: maintNow.Add(-3 * time.Minute), RoundInterval: 30 * time.Second},
	}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Database: ":memory:"}
	rr := fakeResourceReader{by: map[string]resource.Usage{
		"swiss": {Backend: "swiss", Measured: true, CPUPercent: 42, MemUsedBytes: 1 << 20},
	}}
	svc, err := admin.New(admin.Deps{
		Config:     func() (*config.Config, error) { return cfg, nil },
		Health:     hs,
		Resources:  rr,
		ServeGrace: 60 * time.Second,
		Upstreams: func(context.Context, *config.Config) ([]adminapi.Upstream, error) {
			return []adminapi.Upstream{{Name: "swiss", Transport: adminapi.UpstreamTransportOCI, Signature: "yes"}}, nil
		},
		Record: func(context.Context, *config.Config, audit.Record) error { return nil },
		Now:    func() time.Time { return maintNow },
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := svc.Upstreams(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := list.Upstreams[0].Resources
	if r == nil || !r.Managed || r.Measured || r.CPUPercent != nil {
		t.Errorf("swiss resources = %+v; want managed, not measured, numbers withheld while serve not reporting", r)
	}
}

func TestResourcesEnabled(t *testing.T) {
	if svc := newResourceHarness(t, fakeResourceReader{}); !svc.ResourcesEnabled() {
		t.Error("ResourcesEnabled = false with Resources wired")
	}
	cfg := &config.Config{Database: ":memory:"}
	svc, err := admin.New(admin.Deps{
		Config: func() (*config.Config, error) { return cfg, nil },
		Record: func(context.Context, *config.Config, audit.Record) error { return nil },
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if svc.ResourcesEnabled() {
		t.Error("ResourcesEnabled = true with no Resources wired")
	}
}

func TestUpstreamResourceHistory(t *testing.T) {
	samples := []resource.Sample{
		{ObservedAt: maintNow.Add(-10 * time.Minute), CPUPercent: 5, MemUsedBytes: 100 << 20, MemLimitBytes: 512 << 20, RxBytes: 1000, TxBytes: 200},
		{ObservedAt: maintNow.Add(-5 * time.Minute), CPUPercent: 9, MemUsedBytes: 120 << 20, MemLimitBytes: 512 << 20, RxBytes: 3000, TxBytes: 600},
	}
	svc := newResourceHarness(t, fakeResourceReader{history: samples})

	// Default window, points mapped oldest-first with counters carried.
	h, err := svc.UpstreamResourceHistory(context.Background(), "swiss", "")
	if err != nil {
		t.Fatalf("UpstreamResourceHistory: %v", err)
	}
	if h.Window != adminapi.DefaultResourceHistoryWindow {
		t.Errorf("window = %q, want default %q", h.Window, adminapi.DefaultResourceHistoryWindow)
	}
	if len(h.Points) != 2 || h.Points[0].CPUPercent != 5 || h.Points[1].RxBytes != 3000 {
		t.Errorf("points = %+v", h.Points)
	}

	// A window outside the closed set is refused.
	if _, err := svc.UpstreamResourceHistory(context.Background(), "swiss", "3h"); err == nil {
		t.Error("UpstreamResourceHistory accepted an out-of-set window")
	}

	// With no resource reader the feature is off and the call is refused.
	cfg := &config.Config{Database: ":memory:"}
	off, err := admin.New(admin.Deps{
		Config: func() (*config.Config, error) { return cfg, nil },
		Record: func(context.Context, *config.Config, audit.Record) error { return nil },
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := off.UpstreamResourceHistory(context.Background(), "swiss", "6h"); err == nil {
		t.Error("UpstreamResourceHistory answered with no resource reader wired")
	}
}
