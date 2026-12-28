package gatteweb

// Per-backend resource accounting (design/adr/0072): a read-only panel on each
// backend's own detail page, slot 50 in the DetailPanel registry, after
// Maintenance's 40. It mounts no routes (it draws no form) and needs no Show gate
// (the render func returns nothing when the backend does not list
// FeatureBackendResources, so a console whose backend measures nothing shows
// nothing).
func init() {
	registerDetailPanel(DetailPanel{ID: "resources", Order: 50, Render: (*Front).resourcesPanel})
}
