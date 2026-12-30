package gatteweb

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// With FeatureOCILifecycle and an oci backend, the detail page draws the
// container lifecycle actions instead of Reconnect: Restart (a confirm link),
// a Stop form that makes the operator type the name, and no inline style or
// onclick (the CSP forbids both).
func TestServerDetail_OCILifecycleActions(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.AddFeature(adminapi.FeatureOCILifecycle)

	s := getBody(t, f, "/servers/casemgmt")
	for _, want := range []string{
		`href="/servers/casemgmt/restart"`,       // Restart (confirm link)
		`action="/servers/casemgmt/stop"`,        // Stop form
		`type its name to confirm`,               // type-the-name on stop
		`placeholder="casemgmt"`,                 // the name to type
	} {
		if !strings.Contains(s, want) {
			t.Errorf("oci detail page is missing %q\n%s", want, s)
		}
	}
	if strings.Contains(s, `action="/servers/casemgmt/redial"`) {
		t.Errorf("an oci backend still shows Reconnect; it should relabel to Restart\n%s", s)
	}
	if strings.Contains(s, "style=") || strings.Contains(s, "onclick") {
		t.Errorf("the detail page emitted an inline style or onclick (CSP forbids both):\n%s", s)
	}
}

// A non-oci backend, even with the feature advertised, keeps Reconnect and
// draws no lifecycle action: the decision is the transport's.
func TestServerDetail_NonOCIKeepsReconnect(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.AddFeature(adminapi.FeatureOCILifecycle)

	s := getBody(t, f, "/servers/docsearch") // remote in the seed
	if !strings.Contains(s, `action="/servers/docsearch/redial"`) {
		t.Errorf("a non-oci backend lost Reconnect\n%s", s)
	}
	if strings.Contains(s, "/servers/docsearch/stop") || strings.Contains(s, "/servers/docsearch/restart") {
		t.Errorf("a non-oci backend drew a container lifecycle action\n%s", s)
	}
}

// Without the feature, an oci backend shows the ordinary Reconnect and none of
// the lifecycle actions: the podman-less published image never draws them.
func TestServerDetail_NoLifecycleWithoutTheFeature(t *testing.T) {
	f, _ := testFrontOn(t)
	s := getBody(t, f, "/servers/casemgmt")
	if !strings.Contains(s, `action="/servers/casemgmt/redial"`) {
		t.Errorf("without the feature the oci backend lost Reconnect\n%s", s)
	}
	if strings.Contains(s, "/servers/casemgmt/stop") || strings.Contains(s, "/servers/casemgmt/restart") {
		t.Errorf("the lifecycle actions were drawn without the feature\n%s", s)
	}
}

// Stopping an oci backend moves it to the stopped state: the detail page then
// draws Start (one click), a stopped badge, and no Stop form.
func TestServerDetail_StoppedShowsStartAndBadge(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.AddFeature(adminapi.FeatureOCILifecycle)

	postForm(t, f, "/servers/casemgmt/stop", url.Values{"confirm": {"casemgmt"}})

	s := getBody(t, f, "/servers/casemgmt")
	if !strings.Contains(s, `action="/servers/casemgmt/start"`) {
		t.Errorf("a stopped backend does not show Start\n%s", s)
	}
	if !strings.Contains(s, ">Stopped<") {
		t.Errorf("a stopped backend does not show the stopped badge\n%s", s)
	}
	if strings.Contains(s, `action="/servers/casemgmt/stop"`) {
		t.Errorf("a stopped backend still shows the Stop form\n%s", s)
	}
}

// The stop form's typed name must match: a confirmation that does not repeat
// the backend's name stops nothing.
func TestServerStop_RefusesAMistypedName(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.AddFeature(adminapi.FeatureOCILifecycle)

	body := postForm(t, f, "/servers/casemgmt/stop", url.Values{"confirm": {"logsearch"}})
	if !strings.Contains(body, "Not stopped") || !strings.Contains(body, "Type the backend") {
		t.Errorf("a mistyped stop confirmation was not refused:\n%s", body)
	}
	// And the backend is not stopped: Start is not drawn.
	s := getBody(t, f, "/servers/casemgmt")
	if strings.Contains(s, `action="/servers/casemgmt/start"`) {
		t.Errorf("a mistyped confirmation stopped the backend anyway\n%s", s)
	}
}

// Restart must not be forwarded for a stopped backend: a stale page that still
// shows Restart would otherwise report a reconnect the stop hold prevents.
func TestServerRestart_RefusedWhileStopped(t *testing.T) {
	f, c := testFrontOn(t)
	c.Server.AddFeature(adminapi.FeatureOCILifecycle)
	postForm(t, f, "/servers/casemgmt/stop", url.Values{"confirm": {"casemgmt"}})

	body := postForm(t, f, "/servers/casemgmt/restart", url.Values{})
	if !strings.Contains(body, "Not restarted") || !strings.Contains(body, "Use Start") {
		t.Errorf("restart of a stopped backend was not refused:\n%s", body)
	}
}

func getBody(t *testing.T, f *Front, path string) string {
	t.Helper()
	w := get(t, f, path)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s: %d\n%s", path, w.Code, w.Body)
	}
	return w.Body.String()
}
