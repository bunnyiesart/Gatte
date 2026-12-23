package gatteweb

import (
	"html/template"
	"net/http"
	"slices"
	"testing"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// The console's top tabs, for every console: MCP Servers / APIs, Holds
// (design/adr/0066) and Users & Access. Everything else is a panel of the
// server-detail page or a section of the Users tab, registered without a
// NavItem. The current page is marked. Holds always lists; the page itself
// reports when the feature is off.
func TestNavFor_TheTopTabs(t *testing.T) {
	want := []string{"MCP Servers / APIs", "Holds", "Users & Access"}
	for _, caps := range []Capabilities{{}, {Manages: true}, {Root: true}, {Manages: true, Root: true}} {
		var labels []string
		current := ""
		for _, n := range navFor("users", caps) {
			labels = append(labels, n.Label)
			if n.Current {
				current = n.Label
			}
		}
		if !slices.Equal(labels, want) {
			t.Errorf("caps %+v: nav = %v, want %v", caps, labels, want)
		}
		if current != "Users & Access" {
			t.Errorf("caps %+v: current = %q, want Users & Access", caps, current)
		}
	}
}

// The Users tab shows exactly one Roles section for every console: the editable
// role list with the managing console and the accounts socket (design/adr/0054),
// the read-only view otherwise, so an operator without them still sees roles.
func TestRolesSlot_EditableOrReadOnlyNeverBoth(t *testing.T) {
	for _, caps := range []Capabilities{{}, {Manages: true}, {Root: true}, {Manages: true, Root: true}} {
		var shown []string
		for _, s := range orderedUsersSections() {
			if (s.ID == "roles" || s.ID == "roles-view") && (s.Show == nil || s.Show(caps)) {
				shown = append(shown, s.ID)
			}
		}
		want := "roles-view"
		if caps.Manages && caps.Root {
			want = "roles"
		}
		if len(shown) != 1 || shown[0] != want {
			t.Errorf("caps %+v: Roles sections shown = %v, want [%s]", caps, shown, want)
		}
	}
}

// The Users tab has People, Roles, Profiles and Quota (design/adr/0061 §4,
// design/adr/0069, design/adr/0071): the blocklist stays in the CLI. roles-view
// is the read-only stand-in for roles when the console cannot edit it; quota is
// the read-only usage section.
func TestUsersSections_PeopleRolesProfilesQuota(t *testing.T) {
	var ids []string
	for _, s := range orderedUsersSections() {
		ids = append(ids, s.ID)
	}
	slices.Sort(ids)
	if want := []string{"people", "profiles", "quota", "roles", "roles-view"}; !slices.Equal(ids, want) {
		t.Fatalf("Users sections = %v, want %v", ids, want)
	}
}

// The server-detail and Users containers draw their panels and sections from
// their own registries (design/adr/0051): each slice appends one from its own
// init(), and the container ranges in Order. A panel can slot between two with
// the gap-of-ten orders without renumbering, and Order ties break by ID.
func TestDetailAndUsersRegistries_OrderByOrderThenID(t *testing.T) {
	savedPanels, savedSections := detailPanels, usersGroups
	t.Cleanup(func() { detailPanels, usersGroups = savedPanels, savedSections })
	detailPanels, usersGroups = nil, nil

	noHTML := func(*Front, *http.Request, adminapi.UpstreamDetail) (template.HTML, error) { return "", nil }
	registerDetailPanel(DetailPanel{ID: "maintenance", Order: 40, Render: noHTML})
	registerDetailPanel(DetailPanel{ID: "tools", Order: 20, Render: noHTML})
	registerDetailPanel(DetailPanel{ID: "secrets", Order: 30, Render: noHTML})
	registerDetailPanel(DetailPanel{ID: "between", Order: 25, Render: noHTML})
	var got []string
	for _, p := range orderedDetailPanels() {
		got = append(got, p.ID)
	}
	want := []string{"tools", "between", "secrets", "maintenance"}
	if len(got) != len(want) {
		t.Fatalf("panel order = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("panel order = %v, want %v", got, want)
		}
	}

	noSec := func(*Front, *http.Request) (template.HTML, error) { return "", nil }
	registerUsersSection(UsersSection{ID: "later", Order: 30, Render: noSec})
	registerUsersSection(UsersSection{ID: "people", Order: 10, Render: noSec})
	registerUsersSection(UsersSection{ID: "roles", Order: 20, Render: noSec})
	got = nil
	for _, s := range orderedUsersSections() {
		got = append(got, s.ID)
	}
	want = []string{"people", "roles", "later"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("section order = %v, want %v", got, want)
		}
	}
}
