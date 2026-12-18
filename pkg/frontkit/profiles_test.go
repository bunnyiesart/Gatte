package frontkit

import (
	"strings"
	"testing"
)

// profileSample is a roles file whose [[profile]] blocks carry the comments
// design/adr/0009 keeps: a header note, a note on a profile, and a note on a
// grant. Every splice test asserts these survive. It also has a [[role]] and a
// [group_to_role] so the tests prove the profile editor touches only profiles.
const profileSample = `# roles and profiles for the lab
[[role]]
name = "tier1"
tools = ["siem.get_event"]

# a read-only view, kept apart from the writing one
[[profile]]
name = "reader"            # approved by alice 2026-01
tools = ["siem.get_event"]
  [profile.grants]
  intel = ["*"]            # read-only lookups

[[profile]]
name = "writer"
  [profile.grants]
  cases = ["get_case", "close_case"]

[group_to_role]
"blue-tier1" = "tier1"
`

func profileByName(t *testing.T, text, name string) ProfileBlock {
	t.Helper()
	b, ok := FindProfile(ParseProfiles(text), name)
	if !ok {
		t.Fatalf("profile %q not found in:\n%s", name, text)
	}
	return b
}

func mustContainProfile(t *testing.T, text string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(text, s) {
			t.Errorf("result lost %q:\n%s", s, text)
		}
	}
}

func TestParseProfiles(t *testing.T) {
	ps := ParseProfiles(profileSample)
	if len(ps) != 2 {
		t.Fatalf("parsed %d profiles, want 2", len(ps))
	}
	reader := profileByName(t, profileSample, "reader")
	if len(reader.Tools) != 1 || reader.Tools[0] != "siem.get_event" {
		t.Errorf("reader.Tools = %v", reader.Tools)
	}
	if got := reader.Grants["intel"]; len(got) != 1 || got[0] != "*" {
		t.Errorf("reader intel grant = %v, want [*]", got)
	}
	writer := profileByName(t, profileSample, "writer")
	if got := writer.Grants["cases"]; len(got) != 2 {
		t.Errorf("writer cases grant = %v, want 2 ids", got)
	}
}

func TestProfileCover(t *testing.T) {
	reader := profileByName(t, profileSample, "reader")
	if c := reader.Cover("siem", "get_event"); !c.Covered || c.How != "explicit" {
		t.Errorf("reader covers siem.get_event: %+v, want explicit", c)
	}
	if c := reader.Cover("intel", "lookup_ip"); !c.Covered || c.How != "wildcard" || c.Revocable {
		t.Errorf("reader covers intel.lookup_ip: %+v, want non-revocable wildcard", c)
	}
	writer := profileByName(t, profileSample, "writer")
	if c := writer.Cover("cases", "get_case"); !c.Covered || c.How != "grant" || !c.Revocable {
		t.Errorf("writer covers cases.get_case: %+v, want revocable grant", c)
	}
	if c := writer.Cover("cases", "delete_case"); c.Covered {
		t.Errorf("writer should not cover cases.delete_case: %+v", c)
	}
}

func TestNewProfile(t *testing.T) {
	out, st := NewProfile(profileSample, "auditor")
	if st != SpliceChanged {
		t.Fatalf("NewProfile status = %v, want SpliceChanged", st)
	}
	if _, ok := FindProfile(ParseProfiles(out), "auditor"); !ok {
		t.Fatalf("auditor not present after NewProfile:\n%s", out)
	}
	// Existing profiles, roles, groups and comments are untouched.
	mustContainProfile(t, out,
		"# roles and profiles for the lab",
		"# approved by alice 2026-01",
		"# a read-only view, kept apart from the writing one",
		`name = "reader"`, `name = "writer"`, `name = "tier1"`,
		`"blue-tier1" = "tier1"`,
	)
	// A duplicate is refused.
	if _, st := NewProfile(out, "auditor"); st != SpliceProfileExists {
		t.Errorf("duplicate NewProfile status = %v, want SpliceProfileExists", st)
	}
	// A name the splice cannot write safely (a quote the TOML string cannot
	// carry) is refused before any edit.
	if _, st := NewProfile(profileSample, `bad"name`); st != SpliceBadName {
		t.Errorf("bad-name NewProfile status = %v, want SpliceBadName", st)
	}
}

func TestAddToolToProfile(t *testing.T) {
	// Into an existing grant list.
	out, st := AddToolToProfile(profileSample, "writer", "cases", "add_note")
	if st != SpliceChanged {
		t.Fatalf("add to existing grant: status = %v", st)
	}
	if got := profileByName(t, out, "writer").Grants["cases"]; len(got) != 3 {
		t.Errorf("writer cases after add = %v, want 3", got)
	}

	// A new server key under an existing [profile.grants].
	out, st = AddToolToProfile(profileSample, "writer", "siem", "get_event")
	if st != SpliceChanged {
		t.Fatalf("add new server key: status = %v", st)
	}
	if got := profileByName(t, out, "writer").Grants["siem"]; len(got) != 1 || got[0] != "get_event" {
		t.Errorf("writer siem after add = %v", got)
	}

	// A new [profile.grants] table on a profile that has none.
	base := "[[profile]]\nname = \"bare\"\n"
	out, st = AddToolToProfile(base, "bare", "cases", "get_case")
	if st != SpliceChanged {
		t.Fatalf("add to bare profile: status = %v", st)
	}
	mustContainProfile(t, out, "[profile.grants]", `"cases" = ["get_case"]`)

	// Dup and wildcard.
	if _, st := AddToolToProfile(profileSample, "writer", "cases", "get_case"); st != SpliceAlready {
		t.Errorf("dup add status = %v, want SpliceAlready", st)
	}
	if _, st := AddToolToProfile(profileSample, "reader", "intel", "lookup_ip"); st != SpliceWildcard {
		t.Errorf("add under wildcard status = %v, want SpliceWildcard", st)
	}
	if _, st := AddToolToProfile(profileSample, "ghost", "cases", "x"); st != SpliceNoProfile {
		t.Errorf("add to missing profile status = %v, want SpliceNoProfile", st)
	}
}

func TestRemoveToolFromProfile(t *testing.T) {
	// Remove a grant id, leaving the other.
	out, st := RemoveToolFromProfile(profileSample, "writer", "cases", "get_case")
	if st != SpliceChanged {
		t.Fatalf("remove grant id: status = %v", st)
	}
	if got := profileByName(t, out, "writer").Grants["cases"]; len(got) != 1 || got[0] != "close_case" {
		t.Errorf("writer cases after remove = %v, want [close_case]", got)
	}

	// Remove the flat-named tool, which empties the list and drops the line.
	out, st = RemoveToolFromProfile(profileSample, "reader", "siem", "get_event")
	if st != SpliceChanged {
		t.Fatalf("remove flat tool: status = %v", st)
	}
	if c := profileByName(t, out, "reader").Cover("siem", "get_event"); c.Covered {
		t.Errorf("reader still covers siem.get_event after remove")
	}

	// A wildcard grant cannot be revoked one tool at a time.
	if _, st := RemoveToolFromProfile(profileSample, "reader", "intel", "lookup_ip"); st != SpliceWildcard {
		t.Errorf("remove under wildcard status = %v, want SpliceWildcard", st)
	}
	if _, st := RemoveToolFromProfile(profileSample, "ghost", "x", "y"); st != SpliceNoProfile {
		t.Errorf("remove from missing profile status = %v, want SpliceNoProfile", st)
	}
}

func TestDeleteProfile(t *testing.T) {
	out, st := DeleteProfile(profileSample, "reader")
	if st != SpliceChanged {
		t.Fatalf("DeleteProfile status = %v", st)
	}
	if _, ok := FindProfile(ParseProfiles(out), "reader"); ok {
		t.Fatalf("reader still present after delete:\n%s", out)
	}
	// The other profile, the role, the group table and the file header survive;
	// the deleted profile's own comment goes with it.
	mustContainProfile(t, out, `name = "writer"`, `name = "tier1"`, `"blue-tier1" = "tier1"`, "# roles and profiles for the lab")
	if strings.Contains(out, "# approved by alice 2026-01") {
		t.Errorf("deleting reader kept its trailing-attached comment:\n%s", out)
	}
	if strings.Contains(out, "\n\n\n") {
		t.Errorf("delete left a triple blank line:\n%s", out)
	}
	if _, st := DeleteProfile(profileSample, "ghost"); st != SpliceNoProfile {
		t.Errorf("delete missing profile status = %v, want SpliceNoProfile", st)
	}
}

// TestProfileEditorLeavesRolesAlone pins that the profile writers never touch a
// [[role]] block, even when a role and a profile share a name.
func TestProfileEditorLeavesRolesAlone(t *testing.T) {
	const shared = `[[role]]
name = "shared"
  [role.grants]
  cases = ["get_case"]

[[profile]]
name = "shared"
  [profile.grants]
  intel = ["lookup_ip"]
`
	out, st := AddToolToProfile(shared, "shared", "intel", "lookup_domain")
	if st != SpliceChanged {
		t.Fatalf("add to profile: status = %v", st)
	}
	// The role's grant is unchanged; only the profile's grew.
	r := roleByName(t, out, "shared")
	if got := r.Grants["intel"]; len(got) != 0 {
		t.Errorf("role gained an intel grant: %v", got)
	}
	p := profileByName(t, out, "shared")
	if got := p.Grants["intel"]; len(got) != 2 {
		t.Errorf("profile intel grant = %v, want 2", got)
	}
}
