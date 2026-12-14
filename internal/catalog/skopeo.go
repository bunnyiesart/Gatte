package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"

	"github.com/bunnyiesart/Gatte/internal/visible"
)

// skopeoResolver is the real IndexResolver: it shells out to skopeo to read
// the manifest-list (index) bytes and hashes them to the index digest. It is
// an adapter, kept out of the pure logic (ref.go/map.go) so tests resolve
// with a Go fake and never exec skopeo (the hard constraint of this slice).
//
// Live skopeo end-to-end proof is deferred to a Linux host with the binary
// present; skopeo is not available on the macOS dev host, so this adapter is
// exercised in tests only through the argv it builds (SkopeoInspectArgv) and,
// optionally, the fakeskopeo stand-in -- never real skopeo.
type skopeoResolver struct {
	// bin is the skopeo binary, resolved against PATH by default, overridable
	// so a deployment can point at an out-of-PATH install and tests can point
	// at the fake (as WithPodmanPath does for the oci dialer).
	bin string
}

// NewSkopeoResolver returns the real resolver. bin defaults to "skopeo" when
// empty.
func NewSkopeoResolver(bin string) IndexResolver {
	if bin == "" {
		bin = "skopeo"
	}
	return &skopeoResolver{bin: bin}
}

// ResolveIndex runs `skopeo inspect --raw -- <ref>` and returns the sha256 of
// the raw manifest-list bytes as the index digest. --raw asks for the
// manifest without platform selection, so the digest is the index's and does
// not depend on the host architecture (ADR-0067 §4 point 1).
//
// Origin verification is NOT done here: it is best-effort, needs an opt-in
// anchor (none exists today), and is wired later (ADR-0067 §3). So Provenance
// comes back with OriginVerified:false; the importer records "no origin
// signature".
func (r *skopeoResolver) ResolveIndex(ctx context.Context, qualifiedRef string) (Resolved, error) {
	// Defence in depth: the caller has already run the ref gate, but this is
	// the point just before a shell-out, so re-check the grammar rather than
	// trust that it was done. A ref that fails here never reaches exec.
	if err := ValidateRefGrammar(qualifiedRef); err != nil {
		return Resolved{}, err
	}
	cmd := exec.CommandContext(ctx, r.bin, SkopeoInspectArgv(qualifiedRef)...)
	raw, err := cmd.Output()
	if err != nil {
		return Resolved{}, fmt.Errorf("catalog: skopeo inspect %q: %w", visible.Escape(qualifiedRef), err)
	}
	if len(raw) == 0 {
		return Resolved{}, fmt.Errorf("catalog: skopeo returned an empty manifest for %q", visible.Escape(qualifiedRef))
	}
	sum := sha256.Sum256(raw)
	return Resolved{
		IndexDigest: "sha256:" + hex.EncodeToString(sum[:]),
		Provenance:  Provenance{OriginVerified: false},
	}, nil
}
