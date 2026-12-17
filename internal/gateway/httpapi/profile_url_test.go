package httpapi

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bunnyiesart/Gatte/internal/access"
	"github.com/bunnyiesart/Gatte/internal/gateway"
)

// The connect surface of design/adr/0069: a profile is addressed by a URL
// path segment under the single OAuth resource (".../mcp/p/<name>"), so each
// profile is a separate MCP server entry -- a separate connection, a separate
// model context. These tests drive that surface the way a real client does.

// profileHarness is the standard harness with a policy that also defines two
// containment profiles, installed on both the gateway and the handler.
func profileHarness(t *testing.T) *harness {
	t.Helper()
	policy, err := access.NewPolicyWithProfiles(
		[]access.Role{
			{Name: "n1-triage", Tools: []string{toolListCases, toolPending, toolSearch}},
			{Name: "dfir-lead", Tools: []string{toolListCases, toolDeleteCase}},
		},
		map[string]string{"soc-n1": "n1-triage", "soc-dfir": "dfir-lead"},
		[]access.Profile{
			{Name: "triage", Grants: map[string][]string{"logsearch": {"*"}}},
			{Name: "casework", Grants: map[string][]string{"casemgmt": {"list_cases"}}},
		},
	)
	if err != nil {
		t.Fatalf("NewPolicyWithProfiles: %v", err)
	}
	return newHarnessWith(t, harnessOptions{
		gateway: func(c *gateway.Config) { c.Policy = policy },
		handler: func(c *Config) { c.Policy = policy },
	})
}

// sessionAt opens a real MCP session at an arbitrary path under the server,
// so a test can connect to a profile URL the way a client configured with it
// would.
func (h *harness) sessionAt(token, path string) *mcp.ClientSession {
	h.t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:             h.server.URL + path,
		HTTPClient:           &http.Client{Transport: authTransport{token: token}},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		h.t.Fatalf("connecting at %q as %q: %v", path, token, err)
	}
	h.t.Cleanup(func() { cs.Close() })
	return cs
}

func TestProfileURLScopesTheSession(t *testing.T) {
	h := profileHarness(t)

	// The unscoped endpoint still serves the role union: the analyst sees both
	// backends' approved tools (backward compatibility).
	if got, want := h.toolNames(h.session(tokenAnalyst)), []string{toolListCases, toolSearch}; !slices.Equal(got, want) {
		t.Fatalf("unscoped /mcp tools = %v, want the union %v", got, want)
	}

	// The triage URL serves only the logsearch tool; the casemgmt tool the
	// role reaches is gone, because the profile does not admit it.
	if got, want := h.toolNames(h.sessionAt(tokenAnalyst, "/mcp/p/triage")), []string{toolSearch}; !slices.Equal(got, want) {
		t.Fatalf("/mcp/p/triage tools = %v, want %v", got, want)
	}
	// The casework URL serves only the casemgmt tool.
	if got, want := h.toolNames(h.sessionAt(tokenAnalyst, "/mcp/p/casework")), []string{toolListCases}; !slices.Equal(got, want) {
		t.Fatalf("/mcp/p/casework tools = %v, want %v", got, want)
	}
}

func TestProfileURLDispatchIsScoped(t *testing.T) {
	h := profileHarness(t)
	// Calling the casemgmt tool through the triage URL is refused even though
	// the analyst's role reaches it -- the profile boundary, enforced on the
	// call path, not only in the list.
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + toolListCases + `","arguments":{}}}`
	res := h.post("/mcp/p/triage", "Bearer "+tokenAnalyst, call)
	got := body(t, res)
	// A forbidden call surfaces as a JSON-RPC error carrying the opaque
	// forbidden text, and the upstream is never reached.
	if strings.Contains(got, "case 42") {
		t.Fatalf("casemgmt tool reached the upstream through the triage profile: %s", got)
	}
	if !strings.Contains(got, "error") {
		t.Fatalf("tools/call through the wrong profile did not error: %s", got)
	}
	if calls := h.dialer.upstream("casemgmt").calls; len(calls) != 0 {
		t.Fatalf("casemgmt upstream was called through the triage profile: %v", calls)
	}
}

func TestUnknownProfileURLIsNotFound(t *testing.T) {
	h := profileHarness(t)
	// An authenticated request naming an undefined profile is 404 -- never a
	// silent fall back to the unscoped union.
	for _, path := range []string{"/mcp/p/ghost", "/mcp/p/triage/extra"} {
		res := h.post(path, "Bearer "+tokenAnalyst, initializeBody)
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s = %d, want 404", path, res.StatusCode)
		}
	}
}

func TestUnknownProfileNameIsNotAnUnauthenticatedOracle(t *testing.T) {
	h := profileHarness(t)
	// Without a token, a profile path -- defined or not -- is 401, the same as
	// the bare endpoint: profile existence is not probeable before auth.
	for _, path := range []string{"/mcp/p/triage", "/mcp/p/ghost"} {
		if res := h.post(path, "", initializeBody); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("POST %s without a token = %d, want 401", path, res.StatusCode)
		}
	}
}

func TestProfileMetadataDiscovery(t *testing.T) {
	h := profileHarness(t)
	// A client connecting to a profile URL discovers metadata at the matching
	// well-known path, and it advertises the single PARENT resource, so one
	// token and one audience cover every profile. The same document answers an
	// undefined profile path, so discovery is not a profile-name oracle.
	for _, path := range []string{
		MetadataPath + "/mcp/p/triage",
		MetadataPath + "/mcp/p/ghost",
	} {
		res, err := http.Get(h.server.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if res.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, res.StatusCode)
		}
		if b := body(t, res); !strings.Contains(b, `"resource": "http://127.0.0.1/mcp"`) {
			t.Errorf("GET %s metadata does not advertise the parent resource: %s", path, b)
		}
	}
}
