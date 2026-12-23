package gatteweb

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHelpPage_GlossaryDefinesRoleGrantQuota: the Words glossary renders the
// role vocabulary (Role, Grant, Quota) and points usage at the read-only
// Users & Access section (design/adr/0071), so the role page's cross-link
// resolves to real definitions.
func TestHelpPage_GlossaryDefinesRoleGrantQuota(t *testing.T) {
	f := testFront(t)
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/help", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET the help page: %d\n%s", w.Code, w.Body)
	}
	s := w.Body.String()
	for _, want := range []string{
		"<dt>Role</dt>",
		"<dt>Grant</dt>",
		"<dt>Quota</dt>",
		"read-only on the Users &amp; Access page",
		"mcp-gateway quota usage",
		// The non_read entry now points at the role vocabulary.
		"a grant (above) never turns it on",
		// The Commands table keeps the quota subcommands honest.
		"Usage also shows read-only on Users &amp; Access.",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the help page is missing %q", want)
		}
	}
}
