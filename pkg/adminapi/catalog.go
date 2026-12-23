package adminapi

import (
	"context"
	"net/http"
	"net/url"
)

// FeatureCatalogImport: GET /v1/catalog and GET /v1/catalog/{name}
// (design/adr/0067 §5), since 1.13.0. The read-only browse of the Docker MCP
// catalog's `type: server` entries and the resolve-and-prefill of one, so the
// console's Container (oci) Add can be sourced from the catalog.
//
// Listed in WhoAmI.Features only alongside FeatureConsoleManages, and only
// where the catalog import can actually run: the catalog ports are wired AND
// podman is on the backend's PATH (the same host gate as FeatureOCIRegister,
// design/adr/0059 §3). The Docker image ships without podman, so there the
// console never draws the "import from the catalog" link, and the endpoints
// answer feature_disabled -- never a broken button. These endpoints NEVER
// register: the resolve only prefills; the write goes through POST /v1/upstreams
// as any oci register does, after the operator confirms the form (ADR-0067 §4/§5).
const FeatureCatalogImport = "catalog_import"

// The origin states a catalog entry's resolve reports (design/adr/0067 §3),
// displayed to the operator before the confirmation gate. Today every mcp/
// image resolves to CatalogOriginNoSignature (the empirical finding of
// ADR-0067 §Verificação empírica); the verified state exists for the day
// Docker publishes verifiable origin signatures. Neither is a gate.
const (
	CatalogOriginVerified    = "verified"
	CatalogOriginNoSignature = "no origin signature"
)

// CatalogServer is one importable (`type: server`) catalog entry as the list
// shows it: its name and the TAG image the catalog publishes. The tag is for
// display only -- the resolve pins the index digest; a tag is never written
// to an entry (design/adr/0067 §2).
type CatalogServer struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

// CatalogServerList answers GET /v1/catalog: the catalog's `type: server`
// entries, sorted. The list is never nil, so an empty catalog is an empty
// array rather than a missing field.
type CatalogServerList struct {
	Servers []CatalogServer `json:"servers"`
}

// CatalogRefusal is a field-naming reason one catalog entry cannot be imported
// as an oci upstream (design/adr/0067 §1/§2): a remote or poci type, a
// command override, host-path volumes (until ADR-0068), per-host egress, or a
// name that is not a valid upstream name. It is shown to the operator as a
// notice, with NO prefilled form -- the entry is not importable. Both strings
// are catalog-derived (untrusted) and are escaped where they are rendered.
type CatalogRefusal struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// CatalogPrefill answers GET /v1/catalog/{name}: either the exact oci entry an
// import would register, PREFILLED for the operator to review and confirm, or
// a Refusal naming why the entry is not importable.
//
// On success (Refusal nil): Image is already RepositoryOf(ref) + "@" +
// <resolved index digest> -- a tag is never present; Network is the wrapper
// policy ("none"); EnvVarNames are the vault NAMES the container receives,
// never values; LiteralEnvNames are config.env variables the catalog gave a
// literal value, to place in the vault by name (the value is never carried);
// OriginState is CatalogOriginVerified or CatalogOriginNoSignature and
// OriginVerified is its boolean, display only, never a gate (ADR-0067 §3);
// ProvenanceCommit is the upstream commit the digest corresponds to, when
// known. The console feeds these into the SAME oci register form the operator
// already knows; writing still requires their explicit submit.
type CatalogPrefill struct {
	Name             string          `json:"name"`
	Image            string          `json:"image,omitempty"`
	Network          string          `json:"network,omitempty"`
	EnvVarNames      []string        `json:"env_var_names,omitempty"`
	LiteralEnvNames  []string        `json:"literal_env_names,omitempty"`
	OriginState      string          `json:"origin_state,omitempty"`
	OriginVerified   bool            `json:"origin_verified,omitempty"`
	ProvenanceCommit string          `json:"provenance_commit,omitempty"`
	Refusal          *CatalogRefusal `json:"refusal,omitempty"`
}

// Importable reports whether the entry prefilled a form (no refusal): the
// console draws the oci form only when it did.
func (p CatalogPrefill) Importable() bool { return p.Refusal == nil }

// CatalogServers reads the catalog's importable `type: server` entries
// (1.13.0, FeatureCatalogImport). Read-only: it writes nothing.
func (c *Client) CatalogServers(ctx context.Context) (CatalogServerList, error) {
	var v CatalogServerList
	return v, c.do(ctx, http.MethodGet, "/v1/catalog", nil, nil, &v)
}

// ResolveCatalogEntry resolves one catalog entry's index digest and returns
// the oci entry an import would register, prefilled, or a refusal (1.13.0,
// FeatureCatalogImport). It NEVER registers: the write is a separate POST
// /v1/upstreams the operator submits after confirming the form (ADR-0067 §5).
func (c *Client) ResolveCatalogEntry(ctx context.Context, name string) (CatalogPrefill, error) {
	var v CatalogPrefill
	return v, c.do(ctx, http.MethodGet, "/v1/catalog/"+url.PathEscape(name), nil, nil, &v)
}
