package gatteweb

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// TestManaged: Gatte runs an oci container and a stdio child itself; it only
// dials a remote MCP server or an HTTP/REST endpoint.
func TestManaged(t *testing.T) {
	for transport, want := range map[string]bool{
		"oci": true, "stdio": true, "remote": false, "http": false,
	} {
		if got := managed(transport); got != want {
			t.Errorf("managed(%q) = %t, want %t", transport, got, want)
		}
	}
}

// rowFor returns the <tr> of the servers list that names backend, so a check
// ties the Kind qualifier to the right row rather than to the page at large.
func rowFor(t *testing.T, body, backend string) string {
	t.Helper()
	for _, row := range strings.Split(body, "<tr>") {
		if strings.Contains(row, ">"+backend+"<") {
			return row
		}
	}
	t.Fatalf("no servers row for %q in:\n%s", backend, body)
	return ""
}

// TestServersList_LabelsManagedVsDialed: the list keeps the transport name and
// adds the muted qualifier — "Gatte-managed" for a container Gatte runs,
// "dialed" for a remote MCP server it only connects to.
func TestServersList_LabelsManagedVsDialed(t *testing.T) {
	f, c := testFrontOn(t)
	registerManagedDialed(t, c.Operator)

	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/servers", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /servers: %d\n%s", w.Code, w.Body)
	}
	body := w.Body.String()

	oci := rowFor(t, body, "box")
	if !strings.Contains(oci, "Container") || !strings.Contains(oci, "Gatte-managed") {
		t.Errorf("the oci row is not labelled Container / Gatte-managed:\n%s", oci)
	}
	remote := rowFor(t, body, "far")
	if !strings.Contains(remote, "Remote MCP") || !strings.Contains(remote, "dialed") {
		t.Errorf("the remote row is not labelled Remote MCP / dialed:\n%s", remote)
	}
}

// TestServerPage_LabelsManagedVsDialed: the detail page's sub-line carries the
// same qualifier for each transport.
func TestServerPage_LabelsManagedVsDialed(t *testing.T) {
	f, c := testFrontOn(t)
	registerManagedDialed(t, c.Operator)

	for _, tc := range []struct{ name, kind, qualifier string }{
		{"box", "Container", "Gatte-managed"},
		{"far", "Remote MCP", "dialed"},
	} {
		w := httptest.NewRecorder()
		f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/servers/"+tc.name, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET /servers/%s: %d\n%s", tc.name, w.Code, w.Body)
		}
		s := w.Body.String()
		if !strings.Contains(s, tc.kind) || !strings.Contains(s, tc.qualifier) {
			t.Errorf("the %s page is not labelled %s / %s:\n%s", tc.name, tc.kind, tc.qualifier, s)
		}
	}
}

// registerManagedDialed adds one oci backend Gatte runs and one remote backend
// it dials, through the fake's register path.
func registerManagedDialed(t *testing.T, op *adminapi.Client) {
	t.Helper()
	ctx := t.Context()
	if _, err := op.RegisterUpstream(ctx, adminapi.RegisterUpstreamRequest{
		Name: "box", Transport: adminapi.UpstreamTransportOCI,
		Image: "example.org/box@sha256:" + strings.Repeat("a", 64),
	}); err != nil {
		t.Fatalf("register oci: %v", err)
	}
	if _, err := op.RegisterUpstream(ctx, adminapi.RegisterUpstreamRequest{
		Name: "far", Transport: adminapi.UpstreamTransportRemote, URL: "https://mcp.example.org/sse",
	}); err != nil {
		t.Fatalf("register remote: %v", err)
	}
}
