// Command fakeskopeo is a stand-in for skopeo, used only by the catalog
// resolver's own exec-wiring test (internal/catalog). It mirrors
// internal/gateway/oci/testdata/fakepodman: a binary that is present on every
// machine (built by the test) and records what it was asked, so the assertion
// runs in CI and on a laptop with no skopeo installed.
//
// The unit tests of the resolver inject a Go fake and need no binary; this
// exists only to prove the real adapter's argv wiring -- the "inspect --raw
// -- <ref>" shape, the "--" separator before the ref -- against a process.
//
// What it emulates, and nothing more:
//
//   - `inspect --raw -- docker://<ref>`: print a fixed manifest-list JSON to
//     stdout. It refuses any other shape, so an adapter that stops emitting the
//     "--" separator, platform-selects instead of --raw, or drops the
//     "docker://" transport prefix real skopeo requires, fails the test instead
//     of silently drifting. (The transport check is the regression guard for
//     the bare-ref bug: a bare reference made live skopeo refuse with "Invalid
//     image name, expected colon-separated transport:reference".)
package main

import (
	"fmt"
	"os"
	"strings"
)

// manifestList is a fixed, minimal OCI image index. Its exact bytes do not
// matter to the test -- the resolver hashes whatever skopeo prints -- only
// that they are stable, so the test can assert a deterministic digest.
const manifestList = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`

func main() {
	args := os.Args[1:]
	if len(args) < 2 || args[0] != "inspect" || args[1] != "--raw" {
		fail("fakeskopeo: expected `inspect --raw -- <ref>`, got %q", args)
	}
	// The "--" separator is the property this fixture polices: the ref must
	// come after it, so a ref that begins with '-' can never be read as a
	// flag (ADR-0067 §2).
	rest := args[2:]
	if len(rest) != 2 || rest[0] != "--" {
		fail("fakeskopeo: ref must be passed after a `--` separator, got %q", rest)
	}
	// Real skopeo requires a transport-qualified image name; without the
	// "docker://" prefix it refuses the bare reference. Policing it here keeps
	// the adapter honest to the live binary's contract.
	if !strings.HasPrefix(rest[1], "docker://") {
		fail("fakeskopeo: image must be transport-qualified (docker://<ref>), got %q", rest[1])
	}
	if strings.TrimPrefix(rest[1], "docker://") == "" {
		fail("fakeskopeo: empty ref")
	}
	fmt.Print(manifestList)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(64)
}
