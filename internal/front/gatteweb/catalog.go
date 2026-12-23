package gatteweb

// The Docker MCP catalog as a SOURCE of the Container (oci) Add, not a nav tab
// (design/adr/0067 §5). It stays inside /servers/new: the oci via grows an
// "import from the catalog" link, which opens a zero-JS list of the catalog's
// `type: server` entries; picking one resolves its index digest server-side
// and re-renders the SAME oci register form, prefilled. The operator reviews
// and confirms that form, then signs -- never an automatic register from the
// list (ADR-0067 §4 point 3 / §5).
//
// Like every other page this is a pure adminapi client (gatteweb.go doctrine):
// GET /v1/catalog lists, GET /v1/catalog/{name} resolves-and-prefills, and the
// write is the existing POST /servers -> RegisterUpstream. The browse and the
// skopeo index resolve run server-side in internal/admin; this front only
// renders what the backend answered. The routes mount from the servers section
// (reg_servers.go), so no new Section or nav item is added.

import (
	"net/http"
	"strings"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// catalogData is the catalog list / refusal page (ui/catalog.html). It shows
// either the list of importable server entries, or, after a pick that is not
// importable, the refusal naming the field that does not map.
type catalogData struct {
	Servers []adminapi.CatalogServer
	// Refusal, set after a pick of a not-importable entry, names the catalog
	// field that does not map and why; the page draws no form (ADR-0067 §5).
	Refusal *adminapi.CatalogRefusal
	// RefusedName is the entry the refusal is about.
	RefusedName string
}

// catalogList is GET /servers/new/catalog: the zero-JS list of the catalog's
// server entries, each a plain link to pick. It gates on FeatureCatalogImport
// (and FeatureConsoleManages, through managed), so without podman the link was
// never drawn and a direct GET 404s -- never a broken list.
func (f *Front) catalogList(w http.ResponseWriter, r *http.Request) {
	if !f.managed(w, r, false, adminapi.FeatureCatalogImport) {
		return
	}
	list, err := f.op.CatalogServers(r.Context())
	f.render(w, r, "catalog", "Import from the Docker MCP catalog", page{Nav: "servers", Data: catalogData{Servers: list.Servers}, Error: errText(err)})
}

// catalogPick is GET /servers/new/catalog/{name}: it resolves the entry's
// index digest server-side and, on success, re-renders the SAME oci register
// form prefilled; on a refusal it shows the field and reason with no form. It
// never registers -- the write is the operator's submit of the prefilled form.
func (f *Front) catalogPick(w http.ResponseWriter, r *http.Request) {
	if !f.managed(w, r, false, adminapi.FeatureCatalogImport) {
		return
	}
	name := r.PathValue("name")
	p, err := f.op.ResolveCatalogEntry(r.Context(), name)
	if err != nil {
		// The fetch or the resolve failed: show the backend's own sentence as a
		// graceful refusal page, never a broken form (ADR-0067 §5).
		f.render(w, r, "catalog", "Import from the Docker MCP catalog", page{Nav: "servers", Data: catalogData{RefusedName: name}, Error: errText(err)})
		return
	}
	if !p.Importable() {
		f.render(w, r, "catalog", "Import from the Docker MCP catalog", page{Nav: "servers", Data: catalogData{Refusal: p.Refusal, RefusedName: p.Name}})
		return
	}
	// Prefill the SAME oci form the operator already knows (ADR-0067 §5). The
	// digest is already pinned onto the image; network is none; the vault names
	// are listed; the origin state and provenance commit are shown as info.
	d := f.newServerData(r, kindOCI)
	d.OCIForm = ociForm{Name: p.Name, Image: p.Image, Network: p.Network, EnvNames: strings.Join(p.EnvVarNames, ", ")}
	d.Import = &catalogImport{
		OriginState:      p.OriginState,
		OriginVerified:   p.OriginVerified,
		ProvenanceCommit: p.ProvenanceCommit,
		LiteralEnvNames:  p.LiteralEnvNames,
	}
	f.renderServerNew(w, r, d, "")
}

// catalogImport is the prefill's catalog-side information shown above the oci
// form: the origin state, the provenance commit and the literal-value env
// var names the operator must place in the vault. All of it is catalog-derived
// (untrusted) and escaped with vis in the template (ADR-0067 §5).
type catalogImport struct {
	OriginState      string
	OriginVerified   bool
	ProvenanceCommit string
	LiteralEnvNames  []string
}
