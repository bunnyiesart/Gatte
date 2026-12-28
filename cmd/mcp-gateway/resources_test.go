package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/internal/registry"
	"github.com/bunnyiesart/Gatte/internal/resource"
	resourcesqlite "github.com/bunnyiesart/Gatte/internal/resource/sqlite"
)

// The resources console runs against the real adapters, like every other
// command here: the samples it prints are rows something actually wrote, so a
// rendering that drifts from what the store holds fails rather than agreeing
// with a fixture of itself.

// migrateResources adds the backend_resources table to an op test environment
// -- newOpTestEnv does not, so the resources command needs it seeded, the way
// openStore migrates it on a real boot.
func migrateResources(t *testing.T, e opTestEnv) {
	t.Helper()
	if err := resourcesqlite.Migrate(e.db); err != nil {
		t.Fatalf("migrate backend_resources: %v", err)
	}
}

// ociEntry is a backend Gatte runs as a container: the transport that has
// resource usage to show.
func ociEntry(name string) registry.UpstreamServer {
	return registry.UpstreamServer{
		Name:      name,
		Transport: registry.TransportOCI,
		Image:     name + "@sha256:" + strings.Repeat("a", 64),
	}
}

// remoteEntry is a backend reached by URL: not run as a container here, so it
// shows "n/a (not Gatte-run)".
func remoteEntry(name string) registry.UpstreamServer {
	return registry.UpstreamServer{
		Name:       name,
		Transport:  registry.TransportRemote,
		RemoteKind: registry.RemoteStreamable,
		URL:        "https://" + name + ".example/mcp",
	}
}

func writeSample(t *testing.T, e opTestEnv, usage ...resource.Usage) {
	t.Helper()
	if err := resourcesqlite.New(e.db).WriteUsage(context.Background(), usage); err != nil {
		t.Fatalf("writing resource samples: %v", err)
	}
}

// TestResourcesList_ShowsNumbersForManagedAndNAForRemote is the command the
// whole feature exists for: an operator seeing which backend is eating the
// box, and seeing at a glance that a backend Gatte does not run has no usage.
func TestResourcesList_ShowsNumbersForManagedAndNAForRemote(t *testing.T) {
	e := newOpTestEnv(t)
	migrateResources(t, e)
	mustRegister(t, e, ociEntry("swiss"))
	mustRegister(t, e, remoteEntry("graylog"))
	writeSample(t, e, resource.Usage{
		Backend: "swiss", Measured: true, CPUPercent: 42.5,
		MemUsedBytes: 210 << 20, MemLimitBytes: 512 << 20,
		ImageBytes: 90 << 20, RWBytes: 10 << 20,
		ObservedAt: time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC),
	})

	if code := runResourcesList(e.opEnv, false); code != exitOK {
		t.Fatalf("exit = %d, want %d. stderr: %s", code, exitOK, e.stderrText())
	}
	out := e.stdoutText()
	for _, want := range []string{"BACKEND", "TRANSPORT", "CPU%", "MEM", "DISK",
		"swiss", "oci", "42.5", "210.0 MiB", "512.0 MiB", "100.0 MiB"} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not mention %q:\n%s", want, out)
		}
	}
	// The remote backend has no container to measure, and the row says so.
	for _, want := range []string{"graylog", "remote", "n/a (not Gatte-run)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not mention %q for the remote backend:\n%s", want, out)
		}
	}
}

// TestResourcesList_OciWithoutASampleIsNotRunning: a container backend that
// was down at the sample, or ran where no podman ever wrote a row, shows "not
// running" rather than a zero that reads as "idle".
func TestResourcesList_OciWithoutASampleIsNotRunning(t *testing.T) {
	e := newOpTestEnv(t)
	migrateResources(t, e)
	mustRegister(t, e, ociEntry("iris"))
	// No sample is written for iris at all.

	if code := runResourcesList(e.opEnv, false); code != exitOK {
		t.Fatalf("exit = %d, want %d. stderr: %s", code, exitOK, e.stderrText())
	}
	out := e.stdoutText()
	if !strings.Contains(out, "iris") || !strings.Contains(out, "not running") {
		t.Errorf("an oci backend with no sample does not read as not running:\n%s", out)
	}
}

// TestResourcesList_JSONCarriesTheJoin pins the machine-readable shape: the
// managed/measured facts, the numbers for a live container, and the absent
// numbers (not zeros) for one that is not.
func TestResourcesList_JSONCarriesTheJoin(t *testing.T) {
	e := newOpTestEnv(t)
	migrateResources(t, e)
	mustRegister(t, e, ociEntry("swiss"))
	mustRegister(t, e, ociEntry("iris")) // registered, never sampled
	mustRegister(t, e, remoteEntry("graylog"))
	writeSample(t, e, resource.Usage{
		Backend: "swiss", Measured: true, CPUPercent: 12.0,
		MemUsedBytes: 64 << 20, MemLimitBytes: 256 << 20,
		ImageBytes: 80 << 20, RWBytes: 5 << 20,
		ObservedAt: time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC),
	})

	if code := runResourcesList(e.opEnv, true); code != exitOK {
		t.Fatalf("exit = %d: %s", code, e.stderrText())
	}
	var got []resourcesJSON
	if err := json.Unmarshal([]byte(e.stdoutText()), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, e.stdoutText())
	}
	if len(got) != 3 {
		t.Fatalf("JSON holds %d rows, want 3", len(got))
	}
	by := map[string]resourcesJSON{}
	for _, r := range got {
		by[r.Backend] = r
	}

	swiss := by["swiss"]
	if !swiss.Managed || !swiss.Measured {
		t.Errorf("swiss row = %+v, want managed and measured", swiss)
	}
	if swiss.CPUPercent == nil || *swiss.CPUPercent != 12.0 {
		t.Errorf("swiss cpu_percent = %v, want 12.0", swiss.CPUPercent)
	}
	if swiss.MemUsedBytes == nil || *swiss.MemUsedBytes != 64<<20 {
		t.Errorf("swiss mem_used_bytes = %v, want %d", swiss.MemUsedBytes, uint64(64<<20))
	}
	if swiss.DiskTotalBytes == nil || *swiss.DiskTotalBytes != (80<<20)+(5<<20) {
		t.Errorf("swiss disk_total_bytes = %v, want image+rw", swiss.DiskTotalBytes)
	}

	iris := by["iris"]
	if !iris.Managed || iris.Measured {
		t.Errorf("iris row = %+v, want managed but not measured", iris)
	}
	if iris.CPUPercent != nil || iris.MemUsedBytes != nil {
		t.Errorf("an unmeasured oci row carries numbers: %+v", iris)
	}
	if !strings.Contains(iris.Note, "not running") {
		t.Errorf("iris note = %q, want it to say not running", iris.Note)
	}

	graylog := by["graylog"]
	if graylog.Managed || graylog.Measured {
		t.Errorf("graylog row = %+v, want neither managed nor measured", graylog)
	}
	if graylog.Note != resourcesNotManaged {
		t.Errorf("graylog note = %q, want %q", graylog.Note, resourcesNotManaged)
	}
}

// TestResourcesList_NoBackendsIsAProblem: nothing registered is exit 1 with a
// line that says why, the same shape quota list uses for an empty policy.
func TestResourcesList_NoBackendsIsAProblem(t *testing.T) {
	e := newOpTestEnv(t)
	migrateResources(t, e)

	if code := runResourcesList(e.opEnv, false); code != exitProblem {
		t.Fatalf("exit = %d, want %d for an empty registry", code, exitProblem)
	}
	if !strings.Contains(e.stdoutText(), "nothing to measure") {
		t.Errorf("the empty case does not explain itself:\n%s", e.stdoutText())
	}
}

// TestCmdResources_ListIsTheDefault: a bare "resources" and "resources -json"
// both run list, while a misspelled subcommand is reported.
func TestCmdResources_Dispatch(t *testing.T) {
	t.Run("unknown subcommand", func(t *testing.T) {
		out, errBuf := &strings.Builder{}, &strings.Builder{}
		if code := cmdResources([]string{"usage"}, out, errBuf); code != exitCannotRun {
			t.Errorf("resources usage exited %d, want %d", code, exitCannotRun)
		}
		if !strings.Contains(errBuf.String(), "unknown") {
			t.Errorf("a bad subcommand was not reported as unknown: %s", errBuf.String())
		}
	})

	t.Run("help", func(t *testing.T) {
		out, errBuf := &strings.Builder{}, &strings.Builder{}
		if code := cmdResources([]string{"-h"}, out, errBuf); code != exitOK {
			t.Errorf("resources -h exited %d, want %d", code, exitOK)
		}
		if !strings.Contains(out.String(), "resources list") {
			t.Errorf("help does not describe the command:\n%s", out.String())
		}
	})
}

// TestOpenStoreMigratesTheResourcesTable is design/adr/0072's parity with
// ADR-0030's migration canary: a Migrate written, tested by its own package,
// and never added to the composition root's map would pass every test that
// builds its own database and fail first inside a request on the production
// host.
func TestOpenStoreMigratesTheResourcesTable(t *testing.T) {
	cfg := &config.Config{Database: t.TempDir() + "/gateway.db"}

	db, err := openStore(cfg)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer db.Close()

	if _, err := resourcesqlite.New(db).Usage(context.Background()); err != nil {
		t.Fatalf("reading samples from a freshly opened store: %v -- is resourcesqlite.Migrate registered in openStore?", err)
	}
}
