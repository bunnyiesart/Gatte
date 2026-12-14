package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/bunnyiesart/Gatte/internal/catalog"
	"github.com/bunnyiesart/Gatte/internal/registry"
)

// The CLI catalog tests drive the run* functions with injected fakes against a
// real store.Open(":memory:") (newOpTestEnv), so registering is the same path
// a hand-written oci entry takes -- no network, no skopeo, no podman.

// fakeCatalogSource returns fixture bytes.
type fakeCatalogSource struct {
	data []byte
	err  error
}

func (f fakeCatalogSource) Fetch(context.Context) ([]byte, error) { return f.data, f.err }

// fakeIndexResolver returns a fixed digest.
type fakeIndexResolver struct {
	digest   string
	verified bool
	err      error
}

func (f fakeIndexResolver) ResolveIndex(context.Context, string) (catalog.Resolved, error) {
	if f.err != nil {
		return catalog.Resolved{}, f.err
	}
	return catalog.Resolved{
		IndexDigest: f.digest,
		Provenance:  catalog.Provenance{OriginVerified: f.verified},
	}, nil
}

const testIndexDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// testCatalogYAML is a minimal catalog with an importable server and a remote.
const testCatalogYAML = `
registry:
  time:
    type: server
    image: docker.io/mcp/time:latest
    source:
      commit: abc123
    config:
      secrets:
        - name: time.api_key
          env: TIME_API_KEY
  notion:
    type: remote
    image: docker.io/mcp/notion:latest
`

func testCatalogDeps(verified bool) catalogDeps {
	return catalogDeps{
		source:   fakeCatalogSource{data: []byte(testCatalogYAML)},
		resolver: fakeIndexResolver{digest: testIndexDigest, verified: verified},
	}
}

// TestCatalogImport_YesRegistersUnsigned: `catalog import NAME -yes` writes the
// oci entry through the register path, pinned to the index digest, and leaves
// it unsigned (the operator signs next).
func TestCatalogImport_YesRegistersUnsigned(t *testing.T) {
	e := newOpTestEnv(t)
	code := runCatalogImport(e.opEnv, testCatalogDeps(false), "time", true, e.out, e.err)
	if code != exitOK {
		t.Fatalf("import -yes exit = %d, want %d\nstderr: %s", code, exitOK, e.stderrText())
	}
	got, err := e.upstreams().Get(context.Background(), "time")
	if err != nil {
		t.Fatalf("entry not registered: %v", err)
	}
	if got.Transport != registry.TransportOCI {
		t.Errorf("transport = %q, want oci", got.Transport)
	}
	if got.Image != "docker.io/mcp/time@"+testIndexDigest {
		t.Errorf("image = %q, want the index-pinned ref with no tag", got.Image)
	}
	// Registered but unsigned: the output tells the operator to sign.
	if !strings.Contains(e.bothText(), "NOT SIGNED") {
		t.Errorf("import did not warn the entry is unsigned:\n%s", e.bothText())
	}
}

// TestCatalogImport_NoYesWritesNothing: without -yes the entry is printed but
// nothing is written -- the confirmation gate.
func TestCatalogImport_NoYesWritesNothing(t *testing.T) {
	e := newOpTestEnv(t)
	code := runCatalogImport(e.opEnv, testCatalogDeps(false), "time", false, e.out, e.err)
	if code != exitOK {
		t.Fatalf("import (no -yes) exit = %d, want %d", code, exitOK)
	}
	if _, err := e.upstreams().Get(context.Background(), "time"); err == nil {
		t.Fatal("entry was written without -yes")
	}
	out := e.stdoutText()
	if !strings.Contains(out, "docker.io/mcp/time@"+testIndexDigest) {
		t.Errorf("preview did not show the pinned image:\n%s", out)
	}
	if !strings.Contains(out, "-yes") {
		t.Errorf("preview did not tell the operator to re-run with -yes:\n%s", out)
	}
}

// TestCatalogImport_ShowsNoOriginSignature: the default case records "no
// origin signature" and does not block.
func TestCatalogImport_ShowsNoOriginSignature(t *testing.T) {
	e := newOpTestEnv(t)
	runCatalogImport(e.opEnv, testCatalogDeps(false), "time", false, e.out, e.err)
	if !strings.Contains(e.stdoutText(), "no origin signature") {
		t.Errorf("import did not record the origin state:\n%s", e.stdoutText())
	}
}

// TestCatalogImport_RefusesRemote: a remote entry is refused and nothing is
// written, pointing at the ADR-0058 path.
func TestCatalogImport_RefusesRemote(t *testing.T) {
	e := newOpTestEnv(t)
	code := runCatalogImport(e.opEnv, testCatalogDeps(false), "notion", true, e.out, e.err)
	if code != exitProblem {
		t.Fatalf("importing a remote entry exit = %d, want %d", code, exitProblem)
	}
	if _, err := e.upstreams().Get(context.Background(), "notion"); err == nil {
		t.Fatal("a refused remote entry was written")
	}
	if !strings.Contains(e.stderrText(), "remote") {
		t.Errorf("refusal did not name the remote path:\n%s", e.stderrText())
	}
}

// TestCatalogImport_UnknownName: a name not in the catalog is a problem, not a
// crash.
func TestCatalogImport_UnknownName(t *testing.T) {
	e := newOpTestEnv(t)
	code := runCatalogImport(e.opEnv, testCatalogDeps(false), "nope", true, e.out, e.err)
	if code != exitProblem {
		t.Fatalf("unknown name exit = %d, want %d", code, exitProblem)
	}
}

// TestCatalogList_ListsServers: list shows the server entry and not the
// remote.
func TestCatalogList_ListsServers(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCatalogList(testCatalogDeps(false), "", &out, &errBuf)
	if code != exitOK {
		t.Fatalf("list exit = %d, want %d\n%s", code, exitOK, errBuf.String())
	}
	if !strings.Contains(out.String(), "time") {
		t.Errorf("list did not show the server entry:\n%s", out.String())
	}
	if strings.Contains(out.String(), "notion") {
		t.Errorf("list showed a non-server (remote) entry:\n%s", out.String())
	}
}

// TestCatalogShow_PrintsDigestAndOrigin: show resolves the index digest and
// prints the origin state.
func TestCatalogShow_PrintsDigestAndOrigin(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCatalogShow(testCatalogDeps(false), "time", &out, &errBuf)
	if code != exitOK {
		t.Fatalf("show exit = %d, want %d\n%s", code, exitOK, errBuf.String())
	}
	if !strings.Contains(out.String(), testIndexDigest) {
		t.Errorf("show did not print the resolved digest:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "no origin signature") {
		t.Errorf("show did not print the origin state:\n%s", out.String())
	}
}

// TestCatalogShow_RefusedEntry: showing a remote entry explains it cannot be
// imported.
func TestCatalogShow_RefusedEntry(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCatalogShow(testCatalogDeps(false), "notion", &out, &errBuf)
	if code != exitProblem {
		t.Fatalf("show of a remote entry exit = %d, want %d", code, exitProblem)
	}
	if !strings.Contains(out.String(), "cannot be imported") {
		t.Errorf("show did not explain the refusal:\n%s", out.String())
	}
}
