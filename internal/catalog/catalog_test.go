package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// fakeCatalog is an in-memory CatalogSource: it returns fixture bytes, so no
// test touches the network.
type fakeCatalog struct {
	data []byte
	err  error
}

func (f fakeCatalog) Fetch(context.Context) ([]byte, error) { return f.data, f.err }

// fakeResolver is an in-memory IndexResolver: it returns a fixed digest and
// provenance, so no test shells out to skopeo. It records the last ref it was
// asked, so a test can assert the QUALIFIED ref reaches it.
type fakeResolver struct {
	digest   string
	verified bool
	revision string
	lastRef  string
	err      error
}

func (f *fakeResolver) ResolveIndex(_ context.Context, ref string) (Resolved, error) {
	f.lastRef = ref
	if f.err != nil {
		return Resolved{}, f.err
	}
	return Resolved{
		IndexDigest: f.digest,
		Provenance:  Provenance{OriginVerified: f.verified, Revision: f.revision},
	}, nil
}

// fixtureBytes reads the committed fixture catalog.
func fixtureBytes(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "catalog.yaml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return data
}

// TestParse_Fixture parses the committed catalog and checks the fields the
// importer reads, including the name coming from the map key.
func TestParse_Fixture(t *testing.T) {
	cat, err := Parse(fixtureBytes(t))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	time, ok := cat.Lookup("time")
	if !ok {
		t.Fatal("fixture has no \"time\" entry")
	}
	if time.Name != "time" {
		t.Errorf("name = %q, want \"time\" (from the map key)", time.Name)
	}
	if time.Type != TypeServer {
		t.Errorf("type = %q, want server", time.Type)
	}
	if time.Image != "docker.io/mcp/time:latest" {
		t.Errorf("image = %q", time.Image)
	}
	if time.Source.Commit == "" {
		t.Error("source.commit not parsed")
	}
	if len(time.Config.Secrets) != 1 || time.Config.Secrets[0].Env != "TIME_API_KEY" {
		t.Errorf("secrets = %+v", time.Config.Secrets)
	}
	if !time.Run.DisableNetwork {
		t.Error("run.disableNetwork not parsed")
	}
}

// TestServerNames_OnlyServers lists only type:server entries, sorted.
func TestServerNames_OnlyServers(t *testing.T) {
	cat, err := Parse(fixtureBytes(t))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	names := cat.ServerNames()
	for _, n := range names {
		e, _ := cat.Lookup(n)
		if e.Type != TypeServer {
			t.Errorf("ServerNames returned %q of type %q", n, e.Type)
		}
	}
	// notion (remote) and perplexity (poci) must be absent.
	for _, bad := range []string{"notion", "perplexity"} {
		for _, n := range names {
			if n == bad {
				t.Errorf("ServerNames included non-server %q", bad)
			}
		}
	}
}

// TestFlow_FixtureNoNetwork drives the whole domain flow -- fetch (fake),
// parse, qualify, resolve (fake), map -- for the importable entry, proving it
// runs with no network and no skopeo, and that the QUALIFIED ref is what
// reaches the resolver.
func TestFlow_FixtureNoNetwork(t *testing.T) {
	src := fakeCatalog{data: fixtureBytes(t)}
	res := &fakeResolver{digest: testDigest}

	data, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	cat, err := Parse(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	entry, ok := cat.Lookup("time")
	if !ok {
		t.Fatal("no time entry")
	}
	ref, _, err := QualifyForImport(entry.Image)
	if err != nil {
		t.Fatalf("qualify: %v", err)
	}
	resolved, err := res.ResolveIndex(context.Background(), ref)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res.lastRef != "docker.io/mcp/time:latest" {
		t.Errorf("resolver saw ref %q, want the qualified tag ref", res.lastRef)
	}
	built, err := BuildEntry(entry, ref, resolved.IndexDigest)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if built.Entry.Image != "docker.io/mcp/time@"+testDigest {
		t.Errorf("image = %q", built.Entry.Image)
	}
}

// TestParse_Rejects covers the parser's guards on hostile/malformed input.
func TestParse_Rejects(t *testing.T) {
	if _, err := Parse(nil); err == nil {
		t.Error("Parse(nil) did not error")
	}
	if _, err := Parse([]byte("not: a catalog\n")); err == nil {
		t.Error("Parse of a document with no registry table did not error")
	}
}

// TestSkopeoResolver_ExecWiring builds the fakeskopeo stand-in and runs the
// real skopeoResolver against it, proving the argv wiring (inspect --raw --
// <ref>, the "--" separator) drives a process and that the digest is the
// sha256 of what the binary printed. The unit tests above inject a Go fake and
// need no binary; this is the one test that execs, mirroring the oci dialer's
// fakepodman wiring test.
func TestSkopeoResolver_ExecWiring(t *testing.T) {
	bin := buildFakeSkopeo(t)
	r := NewSkopeoResolver(bin)
	resolved, err := r.ResolveIndex(context.Background(), "docker.io/mcp/time:latest")
	if err != nil {
		t.Fatalf("ResolveIndex: %v", err)
	}
	// fakeskopeo prints a fixed manifest list; the digest must be its sha256.
	const manifestList = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	sum := sha256.Sum256([]byte(manifestList))
	want := "sha256:" + hex.EncodeToString(sum[:])
	if resolved.IndexDigest != want {
		t.Errorf("index digest = %q, want %q", resolved.IndexDigest, want)
	}
	if resolved.Provenance.OriginVerified {
		t.Error("origin should be unverified: no anchor, no signature (ADR-0067 §3)")
	}
}

// buildFakeSkopeo compiles the stand-in binary once per test.
func buildFakeSkopeo(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "fakeskopeo")
	cmd := exec.Command("go", "build", "-o", out, "./testdata/fakeskopeo")
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building fakeskopeo: %v\n%s", err, combined)
	}
	return out
}
