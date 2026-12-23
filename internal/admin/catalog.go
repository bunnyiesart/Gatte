package admin

// The console sources its Container (oci) Add from the Docker MCP catalog
// (design/adr/0067 §5). Two read-only operations live here and only here, so
// both the CLI (cmd/mcp-gateway catalog) and the console reuse the SAME domain
// (internal/catalog) and the SAME host gate as the oci register:
//
//   - CatalogServers: fetch catalog.yaml and list its `type: server` entries.
//   - ResolveCatalogEntry: fetch, look one up, qualify and grammar-check its
//     ref, resolve the manifest-list (index) digest with skopeo, and return
//     the exact oci entry an import would register, PREFILLED -- or a typed
//     refusal naming the field that does not map.
//
// NEITHER registers. The write is the operator's explicit POST /v1/upstreams,
// through the existing oci register path (RegisterUpstream), after they confirm
// the prefilled form (ADR-0067 §4 point 3 / §5): picking only prefills. The
// fetch and the resolve are injected ports (ManageDeps.CatalogSource /
// CatalogResolver), so tests run with a fixture catalog and a fake resolver --
// no network, no skopeo, no podman.

import (
	"context"
	"errors"
	"strings"

	"github.com/bunnyiesart/Gatte/internal/catalog"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// CatalogImport reports whether the catalog browse-and-prefill can run through
// this backend (design/adr/0067 §5): the console manages, the catalog ports
// are wired and the host has podman -- the same host gate as OCIRegister, so a
// host without podman never offers the link (ADR-0059 §3). whoami lists
// FeatureCatalogImport on it.
func (s *Service) CatalogImport() bool {
	return s.ConsoleManages() && s.d.CatalogSource != nil && s.d.CatalogResolver != nil && s.ociRuntime() == nil
}

// catalogReady runs the same checks CatalogImport reports on, as a managing
// operation: console_manages on, the ports wired, and podman present. It is
// the point a direct call (one the console would not have drawn a link for)
// still gets the reason rather than a nil-port panic or an entry no dial here
// could run.
func (s *Service) catalogReady() (*config.Config, error) {
	cfg, err := s.managing()
	if err != nil {
		return nil, err
	}
	if err := need(s.d.CatalogSource != nil && s.d.CatalogResolver != nil, "catalog source"); err != nil {
		return nil, err
	}
	if err := s.ociRuntime(); err != nil {
		// The link is not drawn without podman (FeatureCatalogImport); a direct
		// call still gets the reason (design/adr/0059 §3, 0067 §5).
		return nil, adminapi.NewError(adminapi.CodeFeatureDisabled,
			"the Docker MCP catalog import is off here: %v (design/adr/0059 §3, 0067 §5)", err).With("requires", "podman")
	}
	return cfg, nil
}

// fetchCatalog fetches and parses the catalog through the injected source. Its
// failures -- egress down, an over-ceiling or malformed document -- come back
// as a plain adminapi error whose message the console renders as a graceful
// refusal page, never a broken list (design/adr/0067 §5).
func (s *Service) fetchCatalog(ctx context.Context) (*catalog.Catalog, error) {
	data, err := s.d.CatalogSource.Fetch(ctx)
	if err != nil {
		return nil, adminapi.NewError(adminapi.CodeInternal, "the Docker MCP catalog could not be fetched: %v", err)
	}
	cat, err := catalog.Parse(data)
	if err != nil {
		return nil, adminapi.NewError(adminapi.CodeInternal, "the Docker MCP catalog could not be read: %v", err)
	}
	return cat, nil
}

// CatalogServers is GET /v1/catalog: the catalog's importable `type: server`
// entries, sorted, each with its display tag. Read-only. The list is never
// nil.
func (s *Service) CatalogServers(ctx context.Context) (adminapi.CatalogServerList, error) {
	out := adminapi.CatalogServerList{Servers: []adminapi.CatalogServer{}}
	if _, err := s.catalogReady(); err != nil {
		return out, err
	}
	cat, err := s.fetchCatalog(ctx)
	if err != nil {
		return out, err
	}
	for _, name := range cat.ServerNames() {
		entry, _ := cat.Lookup(name)
		out.Servers = append(out.Servers, adminapi.CatalogServer{Name: name, Image: entry.Image})
	}
	return out, nil
}

// ResolveCatalogEntry is GET /v1/catalog/{name}: it resolves one catalog
// entry's index digest and returns the oci entry an import would register,
// prefilled, or a typed refusal. It never registers (ADR-0067 §5).
//
// The type gate runs first, WITHOUT a shell-out: catalog.BuildEntry returns a
// remote/poci refusal before it touches the digest, so a non-server entry
// never reaches skopeo. Only a `type: server` entry is qualified and resolved.
func (s *Service) ResolveCatalogEntry(ctx context.Context, name string) (adminapi.CatalogPrefill, error) {
	if _, err := s.catalogReady(); err != nil {
		return adminapi.CatalogPrefill{}, err
	}
	cat, err := s.fetchCatalog(ctx)
	if err != nil {
		return adminapi.CatalogPrefill{}, err
	}
	entry, found := cat.Lookup(name)
	if !found {
		return adminapi.CatalogPrefill{}, adminapi.NewError(adminapi.CodeNotFound, "no catalog entry named %q", name).With("name", name)
	}

	// Type gate before any shell-out: for a remote/poci entry BuildEntry
	// returns the typed refusal before it reads the digest, so skopeo is never
	// run on a non-server (design/adr/0067 §1).
	if entry.Type != catalog.TypeServer {
		_, berr := catalog.BuildEntry(entry, "", "")
		return catalogRefusal(name, berr), nil
	}

	// The ref gate: a ref that fails here never reaches the resolver. Its error
	// is not a *Refusal (it is the image field's own grammar/anchor rule), so
	// it is shown under the "image" field.
	qualified, _, err := catalog.QualifyForImport(entry.Image)
	if err != nil {
		return adminapi.CatalogPrefill{Name: name, Refusal: &adminapi.CatalogRefusal{Field: "image", Reason: err.Error()}}, nil
	}

	resolved, err := s.d.CatalogResolver.ResolveIndex(ctx, qualified)
	if err != nil {
		return adminapi.CatalogPrefill{}, adminapi.NewError(adminapi.CodeInternal, "the index digest could not be resolved: %v", err)
	}

	built, err := catalog.BuildEntry(entry, qualified, resolved.IndexDigest)
	if err != nil {
		var ref *catalog.Refusal
		if errors.As(err, &ref) {
			return catalogRefusal(name, err), nil
		}
		return adminapi.CatalogPrefill{}, adminapi.NewError(adminapi.CodeInternal, "the catalog entry could not be mapped: %v", err)
	}

	return adminapi.CatalogPrefill{
		Name:             built.Entry.Name,
		Image:            built.Entry.Image,
		Network:          catalogNetwork(built.Entry.Args),
		EnvVarNames:      built.Entry.EnvVarNames,
		LiteralEnvNames:  built.LiteralEnvNames,
		OriginState:      catalogOriginState(resolved),
		OriginVerified:   resolved.Provenance.OriginVerified,
		ProvenanceCommit: catalogProvenanceCommit(resolved, entry),
	}, nil
}

// catalogRefusal turns a *catalog.Refusal into the contract's shape, named by
// the entry. A non-refusal error (none is expected on the type gate) is shown
// under the entry's type, so nothing is silently dropped.
func catalogRefusal(name string, err error) adminapi.CatalogPrefill {
	var ref *catalog.Refusal
	if errors.As(err, &ref) {
		return adminapi.CatalogPrefill{Name: name, Refusal: &adminapi.CatalogRefusal{Field: ref.Field, Reason: ref.Reason}}
	}
	return adminapi.CatalogPrefill{Name: name, Refusal: &adminapi.CatalogRefusal{Field: "type", Reason: err.Error()}}
}

// catalogNetwork reads the --network policy out of a built oci entry's Args,
// for the prefilled form. The importer always writes exactly one such flag.
func catalogNetwork(args []string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--network="); ok {
			return v
		}
	}
	return "none"
}

// catalogOriginState renders the best-effort origin result (design/adr/0067
// §3): verified only when an origin signature was checked against an opt-in
// anchor over the index digest (none today), else "no origin signature". It is
// display only, never a gate.
func catalogOriginState(r catalog.Resolved) string {
	if r.Provenance.OriginVerified {
		return adminapi.CatalogOriginVerified
	}
	return adminapi.CatalogOriginNoSignature
}

// catalogProvenanceCommit is the upstream commit the digest corresponds to:
// the catalog's source.commit, matched against the image's revision label when
// the resolver read one. When both are present and differ, both are shown so
// the mismatch is visible rather than silently resolved.
func catalogProvenanceCommit(r catalog.Resolved, src *catalog.Entry) string {
	catalogCommit := strings.TrimSpace(src.Source.Commit)
	revision := strings.TrimSpace(r.Provenance.Revision)
	switch {
	case revision == "":
		return catalogCommit
	case catalogCommit == "" || catalogCommit == revision:
		return revision
	default:
		return catalogCommit + " (catalog) != " + revision + " (image label)"
	}
}
