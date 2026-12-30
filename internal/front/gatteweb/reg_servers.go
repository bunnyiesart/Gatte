package gatteweb

import "net/http"

// Tab 1 — "MCP Servers / APIs" (design/adr/0051, 0052). One of the two nav tabs
// the revised IA has; the shell owns it, and later Tab-1 slices add panels to
// the detail page through the DetailPanel registry (sections.go), not nav items.
func init() {
	register(Section{
		Nav: NavItem{ID: "servers", Path: "/servers", Label: "MCP Servers / APIs", Order: 10},
		Mount: func(mux *http.ServeMux, f *Front) {
			mux.HandleFunc("GET /servers", f.serversPage)
			mux.HandleFunc("GET /servers/new", f.serverNewPage)
			// The Docker MCP catalog as a source of the oci via, inside
			// /servers/new -- not a new nav tab (design/adr/0067 §5).
			mux.HandleFunc("GET /servers/new/catalog", f.catalogList)
			mux.HandleFunc("GET /servers/new/catalog/{name}", f.catalogPick)
			mux.HandleFunc("POST /servers", f.serverRegister)
			mux.HandleFunc("POST /servers/reload", f.serverReload)
			mux.HandleFunc("GET /servers/{name}", f.serverDetail)
			mux.HandleFunc("POST /servers/{name}/redial", f.serverRedial)
			// oci lifecycle (design/adr/0074): stop is destructive (type the
			// name in the detail form), restart confirms first, start is one
			// click. The feature gate is each handler's.
			mux.HandleFunc("POST /servers/{name}/stop", f.serverStop)
			mux.HandleFunc("POST /servers/{name}/start", f.serverStart)
			mux.HandleFunc("GET /servers/{name}/restart", f.serverRestartConfirm)
			mux.HandleFunc("POST /servers/{name}/restart", f.serverRestart)
			mux.HandleFunc("POST /servers/{name}/sign", f.serverSign)
			mux.HandleFunc("POST /servers/{name}/remove", f.serverRemove)
			// The Refresh link of a reload or redial still pending.
			mux.HandleFunc("GET /serve-requests", f.serveRequestPage)
		},
	})
}
