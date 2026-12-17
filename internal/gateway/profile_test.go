package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/bunnyiesart/Gatte/internal/access"
)

// Profiles are the per-session containment boundary of design/adr/0069: a
// connection that selected a profile is served ONLY that profile's tools,
// even when the caller's roles reach more. These tests pin that the boundary
// holds in BOTH directions -- list and dispatch -- and that it can only
// narrow, never widen, what the roles already allow.

// profilePolicy builds a policy whose single role (for group soc-n1, which is
// the harness analyst's group) reaches every tool in roleTools, plus the named
// profiles. It is installed over a running gateway with applyPolicy.
func profilePolicy(t *testing.T, roleTools []string, profiles []access.Profile) *access.Policy {
	t.Helper()
	p, err := access.NewPolicyWithProfiles(
		[]access.Role{{Name: "n1", Tools: roleTools}},
		map[string]string{"soc-n1": "n1"},
		profiles,
	)
	if err != nil {
		t.Fatalf("NewPolicyWithProfiles: %v", err)
	}
	return p
}

func (h *harness) listNamesInProfile(id access.Identity, profile string) []string {
	h.t.Helper()
	defs, err := h.gw.ListToolsInProfile(context.Background(), id, profile)
	if err != nil {
		h.t.Fatalf("ListToolsInProfile(%q): %v", profile, err)
	}
	names := make([]string, 0, len(defs))
	for _, d := range defs {
		names = append(names, d.Name)
	}
	return names
}

// twoBackends registers logsearch and casemgmt, serves one approved safe tool
// on each, and returns the two namespaced names.
func (h *harness) twoBackends() (logTool, caseTool string) {
	h.t.Helper()
	h.register("logsearch")
	h.register("casemgmt")
	h.serve("logsearch", def("search", "read logs"))
	h.serve("casemgmt", def("list_cases", "read cases"))
	h.mustConnect()
	h.approve("logsearch", "search")
	h.approve("casemgmt", "list_cases")
	return "logsearch.search", "casemgmt.list_cases"
}

// TestProfileScopesListAndDispatch is the core containment property: with a
// role that reaches both backends, a connection scoped to one profile sees and
// can call only that profile's tool, and the other backend's tool -- which the
// union would serve -- is both hidden and refused.
func TestProfileScopesListAndDispatch(t *testing.T) {
	h := newHarness(t, "logsearch.search", "casemgmt.list_cases")
	logTool, caseTool := h.twoBackends()

	h.applyPolicy(profilePolicy(t,
		[]string{logTool, caseTool},
		[]access.Profile{
			{Name: "triage", Grants: map[string][]string{"logsearch": {"*"}}},
			{Name: "casework", Grants: map[string][]string{"casemgmt": {"*"}}},
		},
	))

	// The unscoped connection still sees the union: nothing changed for the
	// bare endpoint (backward compatibility, design/adr/0069).
	if got, want := h.listNames(analyst), []string{caseTool, logTool}; !slices.Equal(got, want) {
		t.Fatalf("unscoped ListTools = %v, want the union %v", got, want)
	}

	// triage sees only the logsearch tool.
	if got, want := h.listNamesInProfile(analyst, "triage"), []string{logTool}; !slices.Equal(got, want) {
		t.Fatalf("triage ListToolsInProfile = %v, want %v", got, want)
	}
	// casework sees only the casemgmt tool.
	if got, want := h.listNamesInProfile(analyst, "casework"), []string{caseTool}; !slices.Equal(got, want) {
		t.Fatalf("casework ListToolsInProfile = %v, want %v", got, want)
	}

	// Dispatch agrees with each list. In triage, the logsearch tool goes
	// through and the casemgmt tool -- reachable by the role, outside the
	// profile -- is refused with the forbidden class.
	triage := Caller{Identity: analyst, SourceAddress: analystSource, Profile: "triage"}
	if _, err := h.gw.Dispatch(context.Background(), triage, logTool, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Dispatch(%q) in triage: unexpected error %v", logTool, err)
	}
	if _, err := h.gw.Dispatch(context.Background(), triage, caseTool, json.RawMessage(`{}`)); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("Dispatch(%q) in triage: err = %v, want ErrForbidden (outside the selected profile)", caseTool, err)
	}

	// And the mirror in casework.
	casework := Caller{Identity: analyst, SourceAddress: analystSource, Profile: "casework"}
	if _, err := h.gw.Dispatch(context.Background(), casework, caseTool, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Dispatch(%q) in casework: unexpected error %v", caseTool, err)
	}
	if _, err := h.gw.Dispatch(context.Background(), casework, logTool, json.RawMessage(`{}`)); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("Dispatch(%q) in casework: err = %v, want ErrForbidden", logTool, err)
	}
}

// TestProfiledListAndDispatchAgree is TestListAndDispatchAgree scoped to a
// profile: over the matrix of in-profile x in-role, everything a profiled list
// returns is dispatchable in that profile, and everything it hides is refused.
func TestProfiledListAndDispatchAgree(t *testing.T) {
	type toolCase struct {
		name      string
		inRole    bool
		inProfile bool
	}
	cases := []toolCase{
		{"both", true, true},
		{"role_only", true, false},
		{"profile_only", false, true},
		{"neither", false, false},
	}

	var roleTools, profileTools, allNames []string
	for _, tc := range cases {
		ns := Namespaced("casemgmt", tc.name)
		allNames = append(allNames, ns)
		if tc.inRole {
			roleTools = append(roleTools, ns)
		}
		if tc.inProfile {
			profileTools = append(profileTools, ns)
		}
	}

	// The role must also reach every tool for the gateway to be built with a
	// policy that serves them before the swap; the swap installs the real one.
	h := newHarness(t, allNames...)
	h.register("casemgmt")
	var defs []ToolDef
	for _, tc := range cases {
		defs = append(defs, def(tc.name, "desc "+tc.name))
	}
	h.serve("casemgmt", defs...)
	h.mustConnect()
	for _, tc := range cases {
		h.approve("casemgmt", tc.name)
	}

	h.applyPolicy(profilePolicy(t, roleTools, []access.Profile{{Name: "p", Tools: profileTools}}))

	listed := h.listNamesInProfile(analyst, "p")
	from := Caller{Identity: analyst, SourceAddress: analystSource, Profile: "p"}

	for _, tc := range cases {
		ns := Namespaced("casemgmt", tc.name)
		want := tc.inRole && tc.inProfile // both gates, deny-by-default on each
		isListed := slices.Contains(listed, ns)
		if isListed != want {
			t.Errorf("profiled list contains %q = %v, want %v", ns, isListed, want)
		}
		_, err := h.gw.Dispatch(context.Background(), from, ns, json.RawMessage(`{}`))
		dispatchable := err == nil
		if dispatchable != want {
			t.Errorf("profiled Dispatch(%q) = %v (err=%v), want %v", ns, dispatchable, err, want)
		}
		if isListed != dispatchable {
			t.Errorf("%q: listed=%v but dispatchable=%v -- profiled list and call path disagree", ns, isListed, dispatchable)
		}
	}
}

// TestProfileCannotWidenBeyondRoles pins that a profile only narrows: a tool a
// profile admits but no role grants is neither listed nor dispatchable under
// the profile. Selecting a profile can never be an escalation.
func TestProfileCannotWidenBeyondRoles(t *testing.T) {
	h := newHarness(t, "logsearch.search", "casemgmt.list_cases")
	logTool, caseTool := h.twoBackends()

	// The role reaches ONLY logsearch; the profile names both. The casemgmt
	// tool must stay invisible and uncallable through the profile.
	h.applyPolicy(profilePolicy(t,
		[]string{logTool},
		[]access.Profile{{Name: "wide", Tools: []string{logTool, caseTool}}},
	))

	if got, want := h.listNamesInProfile(analyst, "wide"), []string{logTool}; !slices.Equal(got, want) {
		t.Fatalf("ListToolsInProfile(wide) = %v, want %v -- a profile must not surface a tool no role grants", got, want)
	}
	from := Caller{Identity: analyst, SourceAddress: analystSource, Profile: "wide"}
	if _, err := h.gw.Dispatch(context.Background(), from, caseTool, json.RawMessage(`{}`)); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("Dispatch(%q) in wide: err = %v, want ErrForbidden -- the profile widened past the role", caseTool, err)
	}
}

// TestUnknownProfileFailsClosed pins that addressing a profile the policy does
// not define is refused, never silently widened to the caller's full role
// union -- which is the exact leak profiles exist to close.
func TestUnknownProfileFailsClosed(t *testing.T) {
	h := newHarness(t, "logsearch.search", "casemgmt.list_cases")
	logTool, caseTool := h.twoBackends()

	h.applyPolicy(profilePolicy(t,
		[]string{logTool, caseTool},
		[]access.Profile{{Name: "triage", Grants: map[string][]string{"logsearch": {"*"}}}},
	))

	if _, err := h.gw.ListToolsInProfile(context.Background(), analyst, "ghost"); !errors.Is(err, ErrUnknownProfile) {
		t.Fatalf("ListToolsInProfile(ghost): err = %v, want ErrUnknownProfile", err)
	}
	// A dispatch naming an undefined profile is refused tool by tool, even for
	// a tool the caller's roles reach: no fallback to the union.
	from := Caller{Identity: analyst, SourceAddress: analystSource, Profile: "ghost"}
	if _, err := h.gw.Dispatch(context.Background(), from, logTool, json.RawMessage(`{}`)); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("Dispatch(%q) under an unknown profile: err = %v, want ErrForbidden", logTool, err)
	}
	if _, err := h.gw.Dispatch(context.Background(), from, caseTool, json.RawMessage(`{}`)); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("Dispatch(%q) under an unknown profile: err = %v, want ErrForbidden", caseTool, err)
	}
}

// TestOutsideProfileRefusalIsAudited pins that a call refused by the profile
// boundary writes a trail row with the distinct reason -- the caller IS
// authorized by role, so an operator needs to see it was the profile.
func TestOutsideProfileRefusalIsAudited(t *testing.T) {
	h := newHarness(t, "logsearch.search", "casemgmt.list_cases")
	logTool, caseTool := h.twoBackends()
	_ = logTool

	h.applyPolicy(profilePolicy(t,
		[]string{logTool, caseTool},
		[]access.Profile{{Name: "triage", Grants: map[string][]string{"logsearch": {"*"}}}},
	))

	from := Caller{Identity: analyst, SourceAddress: analystSource, Profile: "triage"}
	if _, err := h.gw.Dispatch(context.Background(), from, caseTool, json.RawMessage(`{}`)); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("Dispatch(%q) in triage: err = %v, want ErrForbidden", caseTool, err)
	}

	rows := h.allAuditRows()
	var found bool
	for _, r := range rows {
		if r.Tool == caseTool && r.Reason == reasonOutsideProfile {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit row for %q with reason %q; rows = %+v", caseTool, reasonOutsideProfile, rows)
	}
}
