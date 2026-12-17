package access

import (
	"errors"
	"slices"
	"testing"
)

// Profiles are the containment boundary of design/adr/0069: a named allowlist
// a caller selects at connect that can only NARROW what the caller's roles
// already allow. These tests pin the domain half of that -- the gateway tests
// pin the end-to-end enforcement.

func TestProfileAllows_FlatGrantsAndWildcard(t *testing.T) {
	pf := Profile{
		Name:   "triage",
		Tools:  []string{"logsearch.search"},
		Grants: map[string][]string{"threatintel": {"*"}, "casemgmt": {"get_case"}},
	}
	cases := map[string]bool{
		"logsearch.search":     true,  // flat, exact
		"logsearch.search2":    false, // no prefix match on the flat list
		"threatintel.lookup":   true,  // wildcard grant
		"threatintel.anything": true,
		"casemgmt.get_case":    true,  // named grant
		"casemgmt.delete_case": false, // not named, no wildcard
		"casemgmt.":            false, // malformed, must not pass under a grant
		"docsearch.find":       false, // backend absent = deny-by-default
	}
	for tool, want := range cases {
		if got := pf.Allows(tool); got != want {
			t.Errorf("Profile.Allows(%q) = %v, want %v", tool, got, want)
		}
	}
}

func TestValidateProfile_SameRulesAsRole(t *testing.T) {
	// The grammar is identical to a role's, so the structural refusals are too
	// (design/adr/0016 rules, reused). One representative of each class.
	bad := []Profile{
		{Name: "has space "},
		{Name: ""},
		{Name: "p", Tools: []string{"casemgmt.x "}},
		{Name: "p", Grants: map[string][]string{"cas.mgmt": {"x"}}}, // separator in key
		{Name: "p", Grants: map[string][]string{"*": {"x"}}},        // wildcard backend
		{Name: "p", Grants: map[string][]string{"c": {"*", "x"}}},   // "*" mixed with names
		{Name: "p", Grants: map[string][]string{"c": {"a.b"}}},      // separator in id
	}
	for _, pf := range bad {
		if err := ValidateProfile(pf); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("ValidateProfile(%+v) = %v, want ErrInvalidPolicy", pf, err)
		}
	}
	// A well-formed profile passes, including the valid wildcard.
	ok := Profile{Name: "p", Tools: []string{"casemgmt.get_case"}, Grants: map[string][]string{"threatintel": {"*"}}}
	if err := ValidateProfile(ok); err != nil {
		t.Errorf("ValidateProfile(valid) = %v, want nil", err)
	}
}

// policyFixture builds a policy where group soc-n1 reaches both backends, with
// two profiles each scoping one, plus a profile that over-reaches the role.
func policyFixture(t *testing.T) *Policy {
	t.Helper()
	p, err := NewPolicyWithProfiles(
		[]Role{{Name: "n1", Tools: []string{"logsearch.search", "casemgmt.list_cases"}}},
		map[string]string{"soc-n1": "n1"},
		[]Profile{
			{Name: "triage", Grants: map[string][]string{"logsearch": {"*"}}},
			{Name: "casework", Grants: map[string][]string{"casemgmt": {"*"}}},
			{Name: "wide", Tools: []string{"logsearch.search", "casemgmt.delete_case"}},
		},
	)
	if err != nil {
		t.Fatalf("NewPolicyWithProfiles: %v", err)
	}
	return p
}

func TestAuthorizeInProfile_NarrowsAndNeverWidens(t *testing.T) {
	p := policyFixture(t)
	id := Identity{Subject: "u", Groups: []string{"soc-n1"}}

	// In triage: the logsearch tool passes, the casemgmt tool -- reachable by
	// the role, outside the profile -- is forbidden.
	if err := p.AuthorizeInProfile(id, "triage", "logsearch.search"); err != nil {
		t.Errorf("AuthorizeInProfile(triage, logsearch.search) = %v, want nil", err)
	}
	if err := p.AuthorizeInProfile(id, "triage", "casemgmt.list_cases"); !errors.Is(err, ErrForbidden) {
		t.Errorf("AuthorizeInProfile(triage, casemgmt.list_cases) = %v, want ErrForbidden", err)
	}

	// The "wide" profile names casemgmt.delete_case, which NO role grants: the
	// profile cannot widen past the role, so it stays forbidden.
	if err := p.AuthorizeInProfile(id, "wide", "casemgmt.delete_case"); !errors.Is(err, ErrForbidden) {
		t.Errorf("AuthorizeInProfile(wide, casemgmt.delete_case) = %v, want ErrForbidden (no role grants it)", err)
	}

	// An unknown profile fails closed, distinctly.
	if err := p.AuthorizeInProfile(id, "ghost", "logsearch.search"); !errors.Is(err, ErrNoSuchProfile) {
		t.Errorf("AuthorizeInProfile(ghost, ...) = %v, want ErrNoSuchProfile", err)
	}
	// ErrNoSuchProfile is a kind of ErrForbidden at the boundary.
	if err := p.AuthorizeInProfile(id, "ghost", "logsearch.search"); !errors.Is(err, ErrForbidden) {
		t.Errorf("ErrNoSuchProfile must wrap ErrForbidden; got %v", err)
	}
}

func TestAllowedToolsInProfile_Intersection(t *testing.T) {
	p := policyFixture(t)
	id := Identity{Subject: "u", Groups: []string{"soc-n1"}}
	advertised := []string{"logsearch.search", "casemgmt.list_cases", "casemgmt.delete_case", "docsearch.find"}

	if got, want := p.AllowedToolsInProfile(id, "triage", advertised), []string{"logsearch.search"}; !slices.Equal(got, want) {
		t.Errorf("AllowedToolsInProfile(triage) = %v, want %v", got, want)
	}
	if got, want := p.AllowedToolsInProfile(id, "casework", advertised), []string{"casemgmt.list_cases"}; !slices.Equal(got, want) {
		t.Errorf("AllowedToolsInProfile(casework) = %v, want %v", got, want)
	}
	// wide over-reaches: only the tool BOTH the profile and a role allow survives.
	if got, want := p.AllowedToolsInProfile(id, "wide", advertised), []string{"logsearch.search"}; !slices.Equal(got, want) {
		t.Errorf("AllowedToolsInProfile(wide) = %v, want %v (delete_case is in the profile but no role grants it)", got, want)
	}
	// Unknown profile admits nothing.
	if got := p.AllowedToolsInProfile(id, "ghost", advertised); len(got) != 0 {
		t.Errorf("AllowedToolsInProfile(ghost) = %v, want empty", got)
	}
}

func TestProfileAdmitsAndHasProfile(t *testing.T) {
	p := policyFixture(t)
	if !p.HasProfile("triage") || p.HasProfile("ghost") {
		t.Errorf("HasProfile: triage=%v ghost=%v, want true/false", p.HasProfile("triage"), p.HasProfile("ghost"))
	}
	if !p.ProfileAdmits("triage", "logsearch.search") {
		t.Error("ProfileAdmits(triage, logsearch.search) = false, want true")
	}
	if p.ProfileAdmits("triage", "casemgmt.list_cases") {
		t.Error("ProfileAdmits(triage, casemgmt.list_cases) = true, want false")
	}
	if p.ProfileAdmits("ghost", "logsearch.search") {
		t.Error("ProfileAdmits(ghost, ...) = true, want false (unknown profile admits nothing)")
	}
	if got, want := p.ProfileNames(), []string{"casework", "triage", "wide"}; !slices.Equal(got, want) {
		t.Errorf("ProfileNames = %v, want %v", got, want)
	}
}

func TestNewPolicyWithProfiles_RejectsDuplicateAndMalformed(t *testing.T) {
	_, err := NewPolicyWithProfiles(nil, nil, []Profile{{Name: "p"}, {Name: "p"}})
	if !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("duplicate profile: err = %v, want ErrInvalidPolicy", err)
	}
	_, err = NewPolicyWithProfiles(nil, nil, []Profile{{Name: "p", Grants: map[string][]string{"*": {"x"}}}})
	if !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("malformed profile: err = %v, want ErrInvalidPolicy", err)
	}
}

// TestNewPolicyWithProfiles_ClonesProfiles pins the aliasing guard the Policy
// doc demands: mutating the caller's profile slice or grant slice after
// construction must not rewrite what the live policy admits.
func TestNewPolicyWithProfiles_ClonesProfiles(t *testing.T) {
	tools := []string{"logsearch.search"}
	grants := map[string][]string{"casemgmt": {"get_case"}}
	p, err := NewPolicyWithProfiles(
		[]Role{{Name: "n1", Tools: []string{"logsearch.search", "casemgmt.get_case"}}},
		map[string]string{"soc-n1": "n1"},
		[]Profile{{Name: "p", Tools: tools, Grants: grants}},
	)
	if err != nil {
		t.Fatalf("NewPolicyWithProfiles: %v", err)
	}
	// Mutate the caller's backing arrays.
	tools[0] = "logsearch.evil"
	grants["casemgmt"][0] = "delete_case"

	id := Identity{Subject: "u", Groups: []string{"soc-n1"}}
	if !p.ProfileAdmits("p", "logsearch.search") {
		t.Error("mutating the caller's Tools slice rewrote the live profile's flat list")
	}
	if !p.ProfileAdmits("p", "casemgmt.get_case") {
		t.Error("mutating the caller's Grants slice rewrote the live profile's grant")
	}
	if p.ProfileAdmits("p", "casemgmt.delete_case") {
		t.Error("the live profile admitted a tool only the mutated caller slice named")
	}
	_ = id
}
