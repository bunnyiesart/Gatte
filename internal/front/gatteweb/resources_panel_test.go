package gatteweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// The Resource usage panel is a server-detail panel registered at Order 50
// (design/adr/0072); the server page promotes it above Entry, see
// TestServerPage_ResourcesIsTheOverviewAboveEntry. It has no Show gate: the
// render func draws nothing unless the backend lists FeatureBackendResources.
func TestResourcesPanel_RegisteredAtOrder50(t *testing.T) {
	var p *DetailPanel
	for _, d := range orderedDetailPanels() {
		if d.ID == "resources" {
			d := d
			p = &d
			break
		}
	}
	if p == nil {
		t.Fatal("no resources DetailPanel registered")
	}
	if p.Order != 50 {
		t.Fatalf("resources panel Order = %d, want 50", p.Order)
	}
	if p.Show != nil {
		t.Fatal("resources panel must have no Show gate; the render func gates on the feature")
	}
}

// Each resource state renders from the seeded fake without podman: a measured
// oci backend, a remote backend with no container, an oci backend that was not
// up, and the feature turned off.
func TestResourcesPanel_RendersEachState(t *testing.T) {
	f, c := testFrontOn(t)
	ctx := context.Background()
	r := httptest.NewRequest("GET", "/servers/casemgmt", nil)

	get := func(name string) adminapi.UpstreamDetail {
		d, err := c.Operator.GetUpstream(ctx, name)
		if err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		return d
	}

	// (a) measured oci backend: CPU, memory and disk facts, and "measured ... ago".
	html := renderResources(t, f, r, get("casemgmt"))
	for _, want := range []string{"Resource usage", "0.12 cores", "12.4%", "180 MiB", "512 MiB", "228 MiB", "measured", "ago"} {
		if !strings.Contains(html, want) {
			t.Errorf("measured panel is missing %q\n%s", want, html)
		}
	}
	// The measured panel draws value-driven <meter> gauges, no inline style: the
	// CPU bar scaled to one core and the memory bar against the real byte limit.
	for _, want := range []string{
		`<meter class="gauge"`, `max="100"`, `value="12.4"`, // CPU
		`class="gauge ok"`, `max="536870912"`, `value="188743680"`, // memory: 180/512 MiB in bytes
		`aria-label="CPU`, `aria-label="Memory`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("measured panel is missing gauge markup %q\n%s", want, html)
		}
	}
	if strings.Contains(html, "style=") {
		t.Errorf("measured panel emitted an inline style attribute (CSP forbids it):\n%s", html)
	}
	if strings.Contains(html, "n/a (not Gatte-run)") || strings.Contains(html, "Not running") {
		t.Errorf("measured panel shows a non-running state:\n%s", html)
	}

	// (b) remote backend: the n/a (not Gatte-run) empty-state names how it is dialed.
	html = renderResources(t, f, r, get("docsearch"))
	for _, want := range []string{"n/a (not Gatte-run)", "a Remote MCP"} {
		if !strings.Contains(html, want) {
			t.Errorf("remote panel is missing %q\n%s", want, html)
		}
	}

	// (c) oci backend that was not up at the last round: Not running, not "n/a".
	html = renderResources(t, f, r, get("threatintel"))
	if !strings.Contains(html, "Not running") {
		t.Errorf("not-running panel is missing %q\n%s", "Not running", html)
	}
	if strings.Contains(html, "n/a (not Gatte-run)") {
		t.Errorf("a container backend was shown as not Gatte-run:\n%s", html)
	}

	// (d) feature absent: the panel draws nothing.
	c.Server.DropFeature(adminapi.FeatureBackendResources)
	if html := renderResources(t, f, r, get("casemgmt")); html != "" {
		t.Errorf("panel drew %q with the feature absent; want empty", html)
	}
}

// TestResourcesPanel_DrawsSparkline: a measured backend with seeded history
// draws CPU, memory and network sparklines as inline SVG, computed server-side,
// with no inline style attribute (the CSP forbids it) and no script.
func TestResourcesPanel_DrawsSparkline(t *testing.T) {
	f, c := testFrontOn(t)
	ctx := context.Background()
	r := httptest.NewRequest("GET", "/servers/casemgmt", nil)

	d, err := c.Operator.GetUpstream(ctx, "casemgmt")
	if err != nil {
		t.Fatalf("get casemgmt: %v", err)
	}
	html := renderResources(t, f, r, d)

	for _, want := range []string{
		`<svg class="spark"`, `<polyline class="spark-line spark-cpu"`,
		`spark-mem`, `spark-net`, `points="`, `viewBox="0 0 168 32"`,
		"Rx ", "Tx ", // the network summary line, so the trend is never color-only
	} {
		if !strings.Contains(html, want) {
			t.Errorf("sparkline panel is missing %q\n%s", want, html)
		}
	}
	if strings.Contains(html, "style=") {
		t.Errorf("sparkline emitted an inline style attribute (CSP forbids it):\n%s", html)
	}
	if strings.Contains(html, "<script") || strings.Contains(html, "onload") {
		t.Errorf("sparkline emitted script:\n%s", html)
	}
}

// TestServerPage_ResourcesIsTheOverviewAboveEntry: on the backend page the
// Resource usage panel is promoted above the Entry section, so the page opens
// with usage first (VPS-style), rather than rendering with the other panels at
// the bottom. This locks the server.html promotion so the panel-ID match can
// not silently break.
func TestServerPage_ResourcesIsTheOverviewAboveEntry(t *testing.T) {
	f, _ := testFrontOn(t)
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/servers/casemgmt", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /servers/casemgmt: %d\n%s", w.Code, w.Body)
	}
	s := w.Body.String()
	res := strings.Index(s, "<h2>Resource usage</h2>")
	entry := strings.Index(s, "<h2>Entry</h2>")
	if res < 0 {
		t.Fatalf("the Resource usage panel is missing from the backend page:\n%s", s)
	}
	if entry < 0 {
		t.Fatalf("the Entry section is missing from the backend page:\n%s", s)
	}
	if res > entry {
		t.Errorf("Resource usage (at %d) renders after Entry (at %d); it must be the overview above Entry", res, entry)
	}
	// And it is promoted, not duplicated: the panel appears exactly once.
	if n := strings.Count(s, "<h2>Resource usage</h2>"); n != 1 {
		t.Errorf("Resource usage panel appears %d times, want exactly 1 (promoted, not duplicated)", n)
	}
}

func renderResources(t *testing.T, f *Front, r *http.Request, d adminapi.UpstreamDetail) string {
	t.Helper()
	h, err := f.resourcesPanel(r, d)
	if err != nil {
		t.Fatalf("resourcesPanel: %v", err)
	}
	return string(h)
}
