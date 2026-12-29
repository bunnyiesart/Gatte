package gatteweb

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bunnyiesart/Gatte/pkg/frontkit"
)

// TestServersList_ShowsResourceUsagePerRow: with FeatureBackendResources on, the
// servers list carries a Resource usage column so the fleet's CPU and memory read
// at a glance without opening each backend (design/adr/0072). The measured oci
// backend shows value-driven gauges; a remote backend reads n/a; no inline style
// (the CSP forbids it).
func TestServersList_ShowsResourceUsagePerRow(t *testing.T) {
	f, _ := testFrontOn(t)
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/servers", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /servers: %d\n%s", w.Code, w.Body)
	}
	s := w.Body.String()
	for _, want := range []string{
		"<th>Resource usage</th>",
		`<td class="t-usage"`,
		`<meter class="gauge"`, `value="12.4"`, // casemgmt CPU
		`class="gauge ok"`, `value="188743680"`, // casemgmt memory, 180 MiB in bytes
		"n/a", // docsearch (remote) has no container to measure
	} {
		if !strings.Contains(s, want) {
			t.Errorf("servers list is missing %q\n%s", want, s)
		}
	}
	if strings.Contains(s, "style=") {
		t.Errorf("servers list emitted an inline style attribute (CSP forbids it):\n%s", s)
	}
}

// TestServersList_ShowsResourceTotal: with FeatureBackendResources on, the list
// closes with a fleet total so the whole draw reads without adding the rows by
// eye (design/adr/0072). In the seed only casemgmt is measured, so the total
// covers one backend: 12.4% CPU (0.12 cores) and 180/512 MiB of memory, with the
// memory bar over the summed ceiling and no inline style (the CSP forbids it).
func TestServersList_ShowsResourceTotal(t *testing.T) {
	f, _ := testFrontOn(t)
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/servers", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /servers: %d\n%s", w.Code, w.Body)
	}
	s := w.Body.String()
	for _, want := range []string{
		`<tfoot>`,
		`class="totals"`,
		">Total<",
		"1 running",            // only casemgmt measured
		"0.12 cores",           // 12.4% summed as cores
		"12.4%",                // CPU share
		`value="188743680"`,    // summed memory used, 180 MiB in bytes
		`max="536870912"`,      // summed ceiling, 512 MiB in bytes
		"180 MiB / 512 MiB",    // used / limit
	} {
		if !strings.Contains(s, want) {
			t.Errorf("servers list total is missing %q\n%s", want, s)
		}
	}
	if strings.Contains(s, "style=") {
		t.Errorf("servers list emitted an inline style attribute (CSP forbids it):\n%s", s)
	}
}

// TestServerNewPage_NoRolePrefill: the Add API form offers the grant field
// with a placeholder, not a prefilled "analyst" value, so registering never
// grants to a role the operator did not name (and that may not exist).
func TestServerNewPage_NoRolePrefill(t *testing.T) {
	f := testFront(t)
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/servers/new", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /servers/new: %d\n%s", w.Code, w.Body)
	}
	s := w.Body.String()
	if !strings.Contains(s, `name="grant_role"`) {
		t.Fatal("the Add API form has no grant_role field")
	}
	if !strings.Contains(s, `placeholder="e.g. analyst"`) {
		t.Error("the grant_role field should carry a placeholder, not a prefill")
	}
	if strings.Contains(s, `value="analyst"`) {
		t.Error("the grant_role field still prefills \"analyst\"")
	}
}

// TestServerRegister_GrantFailureGetsOwnNotice: when the named role does not
// exist, the grant's refusal is its own error notice on the result page, not a
// line folded into the registration's status blob where it would be missed.
func TestServerRegister_GrantFailureGetsOwnNotice(t *testing.T) {
	f := testFront(t)
	form := url.Values{"name": {"testapi"}, "url": {"https://api.example.com"}, "grant_role": {"ghost"}}
	r := httptest.NewRequest("POST", "/servers", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /servers: %d\n%s", w.Code, w.Body)
	}
	s := w.Body.String()
	msg := "no [[role]] named ghost"
	i := strings.Index(s, msg)
	if i < 0 {
		t.Fatalf("the grant refusal is missing from the result page:\n%s", s)
	}
	// The refusal must sit in an error notice, not the success status notice.
	notice := strings.LastIndex(s[:i], "<div class=\"notice")
	if notice < 0 || !strings.HasPrefix(s[notice:], `<div class="notice error"`) {
		t.Errorf("the grant refusal is not in a notice error block:\n%s", s[max(0, i-120):i+len(msg)])
	}
}

// TestGrantsBackend: a role reaches a backend through [role.grants] or a flat
// "backend.tool" entry; a name that only shares a prefix does not count.
func TestGrantsBackend(t *testing.T) {
	text := "[[role]]\nname = \"ir\"\ntools = []\n[role.grants]\n\"misp\" = [\"*\"]\n" +
		"[[role]]\nname = \"hunt\"\ntools = [\"misp.search\"]\n" +
		"[[role]]\nname = \"other\"\ntools = [\"misp2.search\"]\n"
	var by []string
	for _, b := range frontkit.ParseRoles(text) {
		if grantsBackend(b, "misp") {
			by = append(by, b.Name)
		}
	}
	if strings.Join(by, ",") != "ir,hunt" {
		t.Errorf("roles granting misp = %v, want [ir hunt]", by)
	}
}
