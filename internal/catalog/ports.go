package catalog

import "context"

// CatalogSource fetches the raw catalog.yaml bytes. It is injected so the
// domain never reaches the network itself: the real adapter (httpsCatalog,
// https.go) GETs the Docker catalog under the operator host's egress, while
// tests pass a fake returning fixture bytes. The importer is always started
// by the operator -- web content or tool output never triggers a fetch
// (ADR-0067 §4 point 3).
type CatalogSource interface {
	// Fetch returns the catalog.yaml bytes, or an error. It does no parsing:
	// Parse (catalog.go) turns the bytes into a Catalog.
	Fetch(ctx context.Context) ([]byte, error)
}

// IndexResolver resolves a qualified, grammar-checked tag reference to its
// manifest-list (index) digest, and records what little provenance the image
// carries. It is injected for the same reason as CatalogSource: the real
// adapter (skopeoResolver, skopeo.go) shells out to `skopeo inspect --raw`,
// while tests pass a fake returning a fixed digest -- no skopeo, no podman,
// no network in any test (the hard constraint of this slice).
//
// The digest is the INDEX's, not a platform sub-manifest's (ADR-0067 §4 point
// 1): pinning the index covers the sub-manifests transitively by hash, so the
// object pinned is the object run whatever architecture podman selects.
type IndexResolver interface {
	// ResolveIndex returns the index digest and best-effort provenance for
	// qualifiedRef. qualifiedRef has already passed the ref gate (ref.go), so
	// an implementation may pass it to a shell-out -- after a "--" separator.
	ResolveIndex(ctx context.Context, qualifiedRef string) (Resolved, error)
}

// Resolved is what IndexResolver returns: the pinned index digest and the
// provenance read alongside it.
type Resolved struct {
	// IndexDigest is the manifest-list digest, in "sha256:<64 lowercase hex>"
	// form -- the exact shape registry.validateImage pins an image by, so the
	// built entry's Image is RepositoryOf(ref) + "@" + IndexDigest.
	IndexDigest string
	// Provenance is the best-effort origin state. Today it is "no origin
	// signature" for every mcp/ image (ADR-0067 §Verificação empírica); the
	// fields are here so the day Docker signs, the importer records a verified
	// state without a schema change.
	Provenance Provenance
}

// Provenance is the best-effort origin information for a pinned image. None of
// it is a gate (ADR-0067 §3): it is computed and displayed at import time, so
// the operator sees whether an origin signature exists and which upstream
// commit the digest corresponds to.
type Provenance struct {
	// OriginVerified is true only when an origin signature was verified
	// against an opt-in anchor over the INDEX digest. Today always false.
	OriginVerified bool
	// Revision is the org.opencontainers.image.revision label (the upstream
	// commit), read from the image's in-index attestation when present. Empty
	// when absent. It is matched against the catalog's source.commit at
	// display time (ADR-0067 §2).
	Revision string
}
