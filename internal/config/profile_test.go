package config

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/bunnyiesart/Gatte/internal/access"
)

// [[profile]] is the containment-boundary surface of design/adr/0069: a named
// allowlist carried into the access policy alongside roles. These tests pin
// that the file loads it, validates it with the same rigor a role gets, and
// hands it to the domain through ToAccessPolicy.

func TestLoadProfiles(t *testing.T) {
	c := mustLoad(t, minimalConfig+`
[[role]]
name  = "n1"
tools = ["logsearch.search", "casemgmt.list_cases"]

[[profile]]
name  = "triage"
tools = ["logsearch.search"]
  [profile.grants]
  threatintel = ["*"]

[[profile]]
name = "casework"
  [profile.grants]
  casemgmt = ["list_cases", "get_case"]
`)
	if len(c.Profiles) != 2 {
		t.Fatalf("loaded %d profiles, want 2", len(c.Profiles))
	}

	policy, err := c.ToAccessPolicy()
	if err != nil {
		t.Fatalf("ToAccessPolicy: %v", err)
	}
	if got, want := policy.ProfileNames(), []string{"casework", "triage"}; !slices.Equal(got, want) {
		t.Fatalf("ProfileNames = %v, want %v", got, want)
	}
	// The grant form made it through end to end.
	if !policy.ProfileAdmits("triage", "threatintel.lookup_ip") {
		t.Error("triage should admit threatintel.lookup_ip via its wildcard grant")
	}
	if policy.ProfileAdmits("triage", "casemgmt.list_cases") {
		t.Error("triage should not admit a casemgmt tool")
	}
}

func TestLoadRejectsMalformedProfile(t *testing.T) {
	cases := map[string]string{
		"un-namespaced flat tool": `
[[profile]]
name  = "p"
tools = ["list_cases"]
`,
		"wildcard in flat tools": `
[[profile]]
name  = "p"
tools = ["casemgmt.*"]
`,
		"separator in grant key": `
[[profile]]
name = "p"
  [profile.grants]
  "cas.mgmt" = ["x"]
`,
		"wildcard mixed with names": `
[[profile]]
name = "p"
  [profile.grants]
  casemgmt = ["*", "get_case"]
`,
		"duplicate profile name": `
[[profile]]
name  = "p"
tools = ["casemgmt.get_case"]
[[profile]]
name  = "p"
tools = ["casemgmt.add_note"]
`,
	}
	for label, body := range cases {
		t.Run(label, func(t *testing.T) {
			err := loadErr(t, minimalConfig+body)
			// Load validates, so every one of these must be reported before
			// serve. The grammar refusals wrap access.ErrInvalidPolicy; the
			// file-level ones (un-namespaced, "*" in a flat list, duplicate
			// name) are config's own messages. Either way the refusal must
			// name the profile, so a bad [[profile]] can never slip through.
			if !errors.Is(err, access.ErrInvalidPolicy) && !strings.Contains(err.Error(), "profile ") {
				t.Fatalf("Load error = %v, want a refusal that names the profile", err)
			}
		})
	}
}

// TestFilesWithoutProfilesAreUnchanged pins backward compatibility: a file
// with no [[profile]] loads and builds a policy that defines no profiles, so
// the bare endpoint keeps serving the role union exactly as before.
func TestFilesWithoutProfilesAreUnchanged(t *testing.T) {
	c := mustLoad(t, minimalConfig+`
[[role]]
name  = "n1"
tools = ["casemgmt.list_cases"]
`)
	if len(c.Profiles) != 0 {
		t.Fatalf("a file with no [[profile]] loaded %d profiles", len(c.Profiles))
	}
	policy, err := c.ToAccessPolicy()
	if err != nil {
		t.Fatalf("ToAccessPolicy: %v", err)
	}
	if got := policy.ProfileNames(); len(got) != 0 {
		t.Fatalf("policy has profiles %v, want none", got)
	}
}
