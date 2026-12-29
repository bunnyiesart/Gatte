package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/access"
	accesssqlite "github.com/bunnyiesart/Gatte/internal/access/sqlite"
	auditsqlite "github.com/bunnyiesart/Gatte/internal/audit/sqlite"
	"github.com/bunnyiesart/Gatte/internal/gateway"
	quarantinesqlite "github.com/bunnyiesart/Gatte/internal/quarantine/sqlite"
	"github.com/bunnyiesart/Gatte/internal/quota"
	quotasqlite "github.com/bunnyiesart/Gatte/internal/quota/sqlite"
	"github.com/bunnyiesart/Gatte/internal/registry"
	registrysqlite "github.com/bunnyiesart/Gatte/internal/registry/sqlite"
	"github.com/bunnyiesart/Gatte/internal/resource"
	resourcesqlite "github.com/bunnyiesart/Gatte/internal/resource/sqlite"
	"github.com/bunnyiesart/Gatte/internal/store"
	"github.com/bunnyiesart/Gatte/internal/vault"
)

// containerUpstream is a live connection that runs as a managed container,
// like the oci adapter's upstream: it implements the resource-target seam the
// gateway's ResourceTargets reads.
type containerUpstream struct{ target resource.Target }

func (containerUpstream) ListTools(context.Context) ([]gateway.ToolDef, error) {
	return []gateway.ToolDef{}, nil
}
func (containerUpstream) CallTool(context.Context, string, json.RawMessage) (gateway.Result, error) {
	return gateway.Result{}, nil
}
func (containerUpstream) Close() error                              { return nil }
func (u containerUpstream) ResourceTarget() (resource.Target, bool) { return u.target, true }

// targetDialer returns a containerUpstream for every entry, so a Connect
// populates the gateway's live set with a resource target without podman.
type targetDialer struct{}

func (targetDialer) Dial(_ context.Context, spec gateway.UpstreamSpec, _ map[string]string) (gateway.Upstream, error) {
	return containerUpstream{target: resource.Target{Backend: spec.Name, ContainerName: "mcp-gw-" + spec.Name + "-xy", Image: "img@sha256:aa"}}, nil
}

// noVault is a vault.Provider the gateway never calls here (the test entry
// declares no credential names).
type noVault struct{}

func (noVault) Resolve(context.Context, string) (vault.Secret, error) {
	return vault.Secret{}, errors.New("no vault in this test")
}

// newResourceTestGateway builds a gateway with one container backend ("swiss")
// connected through targetDialer, so its ResourceTargets yields one target
// without podman. The caller must have migrated the stores db already carries
// the registry, quarantine, audit, access and quota tables.
func newResourceTestGateway(t *testing.T, db *sql.DB) *gateway.Gateway {
	t.Helper()
	for _, m := range []func(*sql.DB) error{
		registrysqlite.Migrate, quarantinesqlite.Migrate, auditsqlite.Migrate,
		accesssqlite.Migrate, quotasqlite.Migrate,
	} {
		if err := m(db); err != nil {
			t.Fatal(err)
		}
	}
	reg := registrysqlite.New(db)
	ctx := context.Background()
	if err := reg.Register(ctx, registry.UpstreamServer{Name: "swiss", Transport: registry.TransportStdio, Command: "/bin/true"}); err != nil {
		t.Fatal(err)
	}
	policy, err := access.NewPolicy(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := quota.NewPlan(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := quota.NewGate(plan, quotasqlite.New(db))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(gateway.Config{
		Registry: reg, Vault: noVault{}, Quarantine: quarantinesqlite.New(db), Audit: auditsqlite.New(db),
		Policy: policy, Blocklist: accesssqlite.New(db), Quota: gate, Dialer: targetDialer{},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	return gw
}

// TestMeasureResources_RoundWritesRows: a serve round reads the live managed
// container as a target, measures it with a FakeReader, stamps the [oci] mem
// ceiling, and persists the sample through the sqlite state store -- the whole
// write path of design/adr/0072 §2, exercised without podman.
func TestMeasureResources_RoundWritesRows(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, m := range []func(*sql.DB) error{
		registrysqlite.Migrate, quarantinesqlite.Migrate, auditsqlite.Migrate,
		accesssqlite.Migrate, quotasqlite.Migrate, resourcesqlite.Migrate,
	} {
		if err := m(db); err != nil {
			t.Fatal(err)
		}
	}
	reg := registrysqlite.New(db)
	ctx := context.Background()
	if err := reg.Register(ctx, registry.UpstreamServer{
		Name: "swiss", Transport: registry.TransportStdio, Command: "/bin/true",
	}); err != nil {
		t.Fatal(err)
	}
	policy, err := access.NewPolicy(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := quota.NewPlan(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := quota.NewGate(plan, quotasqlite.New(db))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(gateway.Config{
		Registry:   reg,
		Vault:      noVault{},
		Quarantine: quarantinesqlite.New(db),
		Audit:      auditsqlite.New(db),
		Policy:     policy,
		Blocklist:  accesssqlite.New(db),
		Quota:      gate,
		Dialer:     targetDialer{},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if n := len(gw.ResourceTargets()); n != 1 {
		t.Fatalf("ResourceTargets = %d, want the one container backend", n)
	}

	state := resourcesqlite.New(db)
	s := &serveStack{
		gateway:          gw,
		resources:        &resource.FakeReader{By: map[string]resource.Usage{"swiss": {Measured: true, CPUPercent: 42, MemUsedBytes: 180 << 20, ImageBytes: 90 << 20}}},
		resourceState:    state,
		resourceMemLimit: 512 << 20,
	}
	s.measureResources(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)))

	got, err := state.Usage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u, ok := got["swiss"]
	if !ok {
		t.Fatalf("no row written for swiss; got %+v", got)
	}
	if !u.Measured || u.CPUPercent != 42 || u.MemUsedBytes != 180<<20 {
		t.Errorf("swiss sample = %+v", u)
	}
	if u.MemLimitBytes != 512<<20 {
		t.Errorf("mem limit = %d, want the [oci] ceiling stamped on %d", u.MemLimitBytes, uint64(512<<20))
	}
}

// TestMeasureResources_RoundAppendsHistory: the same round that writes the last
// sample also appends a history point, so the console's sparkline has data
// (design/adr/0073 §3). Exercised without podman via the FakeReader.
func TestMeasureResources_RoundAppendsHistory(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := resourcesqlite.Migrate(db); err != nil {
		t.Fatal(err)
	}
	state := resourcesqlite.New(db)
	ctx := context.Background()
	at := time.Now().UTC()

	// A gateway with no live targets would skip the measure, so build a stack
	// whose reader is handed targets directly via a tiny gateway is overkill
	// here: drive measureResources through a reader that returns one measured
	// sample for the one target the gateway yields.
	gw := newResourceTestGateway(t, db)
	s := &serveStack{
		gateway:          gw,
		resources:        &resource.FakeReader{By: map[string]resource.Usage{"swiss": {Measured: true, CPUPercent: 7, MemUsedBytes: 32 << 20, ObservedAt: at}}},
		resourceState:    state,
		resourceMemLimit: 256 << 20,
	}
	s.measureResources(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)))

	points, err := state.History(ctx, "swiss", at.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 1 {
		t.Fatalf("history has %d points, want 1: %+v", len(points), points)
	}
	if points[0].CPUPercent != 7 || points[0].MemLimitBytes != 256<<20 {
		t.Errorf("history point = %+v, want cpu 7 and the stamped mem ceiling", points[0])
	}
}

// TestMeasureResources_NoReaderIsNoOp: with the ports nil (no podman), a round
// writes nothing and does not panic.
func TestMeasureResources_NoReaderIsNoOp(t *testing.T) {
	s := &serveStack{}
	s.measureResources(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)))
}
