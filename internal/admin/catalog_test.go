package admin_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/internal/audit"
	"github.com/bunnyiesart/Gatte/internal/catalog"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// fakeCatalogSource returns fixture catalog.yaml bytes (or an error), so the
// service is driven without the network -- the hard constraint of this slice.
type fakeCatalogSource struct {
	data []byte
	err  error
}

func (f fakeCatalogSource) Fetch(context.Context) ([]byte, error) { return f.data, f.err }

// fakeResolver returns a fixed index digest for any ref, recording the refs it
// was asked for so a test can prove a non-server entry never reached it.
type fakeResolver struct {
	digest   string
	err      error
	revision string
	asked    []string
}

func (f *fakeResolver) ResolveIndex(_ context.Context, ref string) (catalog.Resolved, error) {
	f.asked = append(f.asked, ref)
	if f.err != nil {
		return catalog.Resolved{}, f.err
	}
	return catalog.Resolved{IndexDigest: f.digest, Provenance: catalog.Provenance{Revision: f.revision}}, nil
}

const fixtureCatalog = `registry:
  fetch:
    image: docker.io/mcp/fetch:latest
    type: server
    source:
      commit: 9ac203d
  duckduckgo:
    image: docker.io/mcp/duckduckgo:latest
    type: server
    config:
      secrets:
        - {name: ddg, env: DUCKDUCKGO_API_KEY}
      env:
        - {name: DUCKDUCKGO_REGION, value: us-en}
  hosted:
    image: docker.io/mcp/hosted:latest
    type: remote
  files:
    image: docker.io/mcp/filesystem:latest
    type: server
    run:
      volumes: ["/data:/data"]
`

const fixtureDigest = "sha256:" + "1111111111111111111111111111111111111111111111111111111111111111"

// catalogService builds a managing service with the catalog ports wired and
// podman "present", so the catalog operations run. source and resolver are
// injected fakes.
func catalogService(t *testing.T, source catalog.CatalogSource, resolver catalog.IndexResolver, podman error) *admin.Service {
	t.Helper()
	svc, err := admin.New(admin.Deps{
		Config: func() (*config.Config, error) {
			c := &config.Config{}
			c.Admin.ConsoleManages = true
			return c, nil
		},
		Record: func(context.Context, *config.Config, audit.Record) error { return nil },
		ManageDeps: admin.ManageDeps{
			RegisterEntry: func(context.Context, *config.Config, adminapi.RegisterUpstreamRequest) (adminapi.RegisterUpstreamResult, error) {
				return adminapi.RegisterUpstreamResult{}, nil
			},
			OCIRuntime:      func() error { return podman },
			CatalogSource:   source,
			CatalogResolver: resolver,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// TestCatalogImport_GatedOnPodmanAndPorts: whoami lists the feature only with
// the ports wired AND podman present, exactly like oci_register.
func TestCatalogImport_GatedOnPodmanAndPorts(t *testing.T) {
	src := fakeCatalogSource{data: []byte(fixtureCatalog)}
	res := &fakeResolver{digest: fixtureDigest}

	if svc := catalogService(t, src, res, nil); !svc.CatalogImport() {
		t.Error("CatalogImport() = false with ports wired and podman present, want true")
	}
	if svc := catalogService(t, src, res, errors.New("no podman")); svc.CatalogImport() {
		t.Error("CatalogImport() = true without podman, want false")
	}
	// Ports absent: not advertised, and the call answers (feature_disabled).
	svc, err := admin.New(admin.Deps{
		Config:     func() (*config.Config, error) { c := &config.Config{}; c.Admin.ConsoleManages = true; return c, nil },
		Record:     func(context.Context, *config.Config, audit.Record) error { return nil },
		ManageDeps: admin.ManageDeps{OCIRuntime: func() error { return nil }},
	})
	if err != nil {
		t.Fatal(err)
	}
	if svc.CatalogImport() {
		t.Error("CatalogImport() = true with no catalog ports, want false")
	}
}

// TestCatalogServers_ListsOnlyServerEntries: the browse lists the two
// `type: server` entries, sorted, and never the remote one.
func TestCatalogServers_ListsOnlyServerEntries(t *testing.T) {
	svc := catalogService(t, fakeCatalogSource{data: []byte(fixtureCatalog)}, &fakeResolver{digest: fixtureDigest}, nil)
	out, err := svc.CatalogServers(context.Background())
	if err != nil {
		t.Fatalf("CatalogServers: %v", err)
	}
	var names []string
	for _, s := range out.Servers {
		names = append(names, s.Name)
	}
	want := []string{"duckduckgo", "files", "fetch"}
	// sorted: duckduckgo, fetch, files
	if len(out.Servers) != 3 || names[0] != "duckduckgo" || names[1] != "fetch" || names[2] != "files" {
		t.Fatalf("servers = %v, want the three server entries sorted (%v excludes the remote one)", names, want)
	}
	for _, s := range out.Servers {
		if s.Name == "hosted" {
			t.Error("the remote entry was listed as importable")
		}
	}
}

// TestResolveCatalogEntry_PrefillsThePinnedOciEntry: a server entry resolves to
// the oci entry an import would register -- image pinned to the index digest (a
// tag never written), network none, the declared secret as an env var NAME,
// the literal-value env var surfaced by name only, and origin "no origin
// signature" with the provenance commit.
func TestResolveCatalogEntry_PrefillsThePinnedOciEntry(t *testing.T) {
	svc := catalogService(t, fakeCatalogSource{data: []byte(fixtureCatalog)}, &fakeResolver{digest: fixtureDigest}, nil)

	p, err := svc.ResolveCatalogEntry(context.Background(), "fetch")
	if err != nil {
		t.Fatalf("ResolveCatalogEntry(fetch): %v", err)
	}
	if !p.Importable() {
		t.Fatalf("fetch refused: %+v", p.Refusal)
	}
	if p.Image != "docker.io/mcp/fetch@"+fixtureDigest {
		t.Errorf("image = %q, want the repo pinned to the index digest (no tag)", p.Image)
	}
	if p.Network != "none" {
		t.Errorf("network = %q, want none", p.Network)
	}
	if p.OriginState != adminapi.CatalogOriginNoSignature || p.OriginVerified {
		t.Errorf("origin = %q/%t, want no-signature/false", p.OriginState, p.OriginVerified)
	}
	if p.ProvenanceCommit != "9ac203d" {
		t.Errorf("provenance commit = %q, want 9ac203d", p.ProvenanceCommit)
	}

	ddg, err := svc.ResolveCatalogEntry(context.Background(), "duckduckgo")
	if err != nil {
		t.Fatalf("ResolveCatalogEntry(duckduckgo): %v", err)
	}
	// EnvVarNames carries the injected NAMES, secrets then config.env (the
	// literal-valued one included -- its name is what Gatte injects from the
	// vault; only its value is withheld). This mirrors the domain's
	// map_test.go TestBuildEntry expectation exactly.
	if !slices.Equal(ddg.EnvVarNames, []string{"DUCKDUCKGO_API_KEY", "DUCKDUCKGO_REGION"}) {
		t.Errorf("env var names = %v, want [DUCKDUCKGO_API_KEY DUCKDUCKGO_REGION]", ddg.EnvVarNames)
	}
	if len(ddg.LiteralEnvNames) != 1 || ddg.LiteralEnvNames[0] != "DUCKDUCKGO_REGION" {
		t.Errorf("literal env names = %v, want [DUCKDUCKGO_REGION] (name only, never the value)", ddg.LiteralEnvNames)
	}
}

// TestResolveCatalogEntry_RemoteRefusedWithoutAShellOut: a remote entry is
// refused with the gatte-remote-add reason, and skopeo is never asked to
// resolve it (the type gate runs before any shell-out).
func TestResolveCatalogEntry_RemoteRefusedWithoutAShellOut(t *testing.T) {
	res := &fakeResolver{digest: fixtureDigest}
	svc := catalogService(t, fakeCatalogSource{data: []byte(fixtureCatalog)}, res, nil)
	p, err := svc.ResolveCatalogEntry(context.Background(), "hosted")
	if err != nil {
		t.Fatalf("ResolveCatalogEntry(hosted): %v", err)
	}
	if p.Importable() || p.Refusal.Field != "type" {
		t.Fatalf("remote entry = %+v, want a type refusal", p)
	}
	for _, ref := range res.asked {
		if ref != "" {
			t.Errorf("skopeo was asked to resolve %q for a remote entry; the type gate must run before any shell-out", ref)
		}
	}
}

// TestResolveCatalogEntry_VolumesRefusedUntil0068: a server mounting host paths
// is refused with the run.volumes reason (ADR-0067 §1).
func TestResolveCatalogEntry_VolumesRefusedUntil0068(t *testing.T) {
	svc := catalogService(t, fakeCatalogSource{data: []byte(fixtureCatalog)}, &fakeResolver{digest: fixtureDigest}, nil)
	p, err := svc.ResolveCatalogEntry(context.Background(), "files")
	if err != nil {
		t.Fatalf("ResolveCatalogEntry(files): %v", err)
	}
	if p.Importable() || p.Refusal.Field != "run.volumes" {
		t.Fatalf("files = %+v, want a run.volumes refusal", p)
	}
}

// TestCatalog_FeatureDisabledWithoutPodman: a direct call with the link never
// drawn (no podman) answers feature_disabled rather than running skopeo.
func TestCatalog_FeatureDisabledWithoutPodman(t *testing.T) {
	svc := catalogService(t, fakeCatalogSource{data: []byte(fixtureCatalog)}, &fakeResolver{digest: fixtureDigest}, errors.New("podman is not on PATH"))
	if _, err := svc.CatalogServers(context.Background()); code(err) != adminapi.CodeFeatureDisabled {
		t.Errorf("CatalogServers without podman = %v, want feature_disabled", err)
	}
	if _, err := svc.ResolveCatalogEntry(context.Background(), "fetch"); code(err) != adminapi.CodeFeatureDisabled {
		t.Errorf("ResolveCatalogEntry without podman = %v, want feature_disabled", err)
	}
}

// TestCatalog_FetchFailureIsGraceful: a catalog that will not fetch comes back
// as a plain error the console can render, not a panic.
func TestCatalog_FetchFailureIsGraceful(t *testing.T) {
	svc := catalogService(t, fakeCatalogSource{err: errors.New("dial tcp: timeout")}, &fakeResolver{digest: fixtureDigest}, nil)
	_, err := svc.CatalogServers(context.Background())
	if err == nil || code(err) != adminapi.CodeInternal {
		t.Fatalf("fetch failure = %v, want an internal error", err)
	}
}

// TestResolveCatalogEntry_NotFound: a name not in the catalog is not_found.
func TestResolveCatalogEntry_NotFound(t *testing.T) {
	svc := catalogService(t, fakeCatalogSource{data: []byte(fixtureCatalog)}, &fakeResolver{digest: fixtureDigest}, nil)
	if _, err := svc.ResolveCatalogEntry(context.Background(), "nope"); code(err) != adminapi.CodeNotFound {
		t.Fatalf("unknown entry = %v, want not_found", err)
	}
}
