package gatteweb

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHelpPage_GlossaryDefinesRoleGrantQuota: the Words glossary renders the
// role vocabulary (Role, Grant, Quota) and the Commands table says quota usage
// is CLI-only, so the role page's cross-link resolves to real definitions.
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
		"no console page by design",
		"mcp-gateway quota usage",
		// The non_read entry now points at the role vocabulary.
		"a grant (above) never turns it on",
		// The Commands table keeps the quota subcommands honest.
		"Usage is CLI-only; there is no quota page.",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the help page is missing %q", want)
		}
	}
}
