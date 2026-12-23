package adminapitest

import (
	"net/http"
	"slices"
	"strings"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// The Docker MCP catalog browse-and-prefill (design/adr/0067 §5): the two
// read-only operations the console's Container (oci) Add is sourced from. The
// fake holds a few `type: server` entries and, for each, the oci entry an
// import would register, prefilled -- or a refusal, so a frontend can render
// both the importable and the not-importable path without skopeo or podman.

func (s *Server) seedCatalog() {
	const (
		fetchDigest = "sha256:" + "1111111111111111111111111111111111111111111111111111111111111111"
		ddgDigest   = "sha256:" + "2222222222222222222222222222222222222222222222222222222222222222"
	)
	s.catalogServers = []adminapi.CatalogServer{
		{Name: "duckduckgo", Image: "mcp/duckduckgo"},
		{Name: "fetch", Image: "mcp/fetch"},
		{Name: "filesystem", Image: "mcp/filesystem"},
	}
	s.catalogPrefill = map[string]adminapi.CatalogPrefill{
		// Importable, no verifiable origin signature (the case for every mcp/
		// image today): the digest is pinned, origin is "no origin signature",
		// and the entry prefills and imports all the same (ADR-0067 §3).
		"fetch": {
			Name:             "fetch",
			Image:            "docker.io/mcp/fetch@" + fetchDigest,
			Network:          "none",
			EnvVarNames:      []string{},
			OriginState:      adminapi.CatalogOriginNoSignature,
			ProvenanceCommit: "9ac203d",
		},
		// Importable with a declared secret and a literal-value env var the
		// operator must place in the vault by name (never the value).
		"duckduckgo": {
			Name:            "duckduckgo",
			Image:           "docker.io/mcp/duckduckgo@" + ddgDigest,
			Network:         "none",
			EnvVarNames:     []string{"DUCKDUCKGO_API_KEY"},
			LiteralEnvNames: []string{"DUCKDUCKGO_REGION"},
			OriginState:     adminapi.CatalogOriginNoSignature,
		},
		// Not importable until ADR-0068 (restricted mounts): a server mounting
		// host paths is refused with the reason, and no form is drawn.
		"filesystem": {
			Name: "filesystem",
			Refusal: &adminapi.CatalogRefusal{
				Field:  "run.volumes",
				Reason: "this server mounts host paths, which needs the restricted-mount channel of design/adr/0068; that is merged as design but not yet implemented, so the entry is refused for now (design/adr/0067 §1)",
			},
		},
	}
}

func (s *Server) catalogServersHandler(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, http.StatusOK, adminapi.CatalogServerList{Servers: slices.Clone(s.catalogServers)})
}

func (s *Server) resolveCatalogEntry(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := r.PathValue("name")
	p, ok := s.catalogPrefill[name]
	if !ok {
		// The name is not in the catalog's server entries. Mirror the real
		// backend's not_found.
		if !slices.ContainsFunc(s.catalogServers, func(c adminapi.CatalogServer) bool { return c.Name == name }) {
			writeErr(w, adminapi.NewError(adminapi.CodeNotFound, "no catalog entry named %q", name).With("name", strings.TrimSpace(name)))
			return
		}
	}
	writeJSON(w, http.StatusOK, p)
}
