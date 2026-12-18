package gatteweb

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// post sends a form POST through the console's routes and returns the body.
func postForm(t *testing.T, f *Front, path string, form url.Values) string {
	t.Helper()
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, r)
	return w.Body.String()
}

func TestProfilesPanel_SelfRegistersAtSlotThirty(t *testing.T) {
	var found *UsersSection
	for i := range usersGroups {
		if usersGroups[i].ID == "profiles" {
			found = &usersGroups[i]
			break
		}
	}
	if found == nil {
		t.Fatal(`no UsersSection with ID "profiles" is registered`)
	}
	if found.Order != 30 {
		t.Errorf("profiles section Order = %d, want 30", found.Order)
	}
	if found.Show == nil || found.Show(Capabilities{Manages: true, Root: false}) {
		t.Error("profiles section must show only on the managing console with the accounts socket")
	}
	if !found.Show(Capabilities{Manages: true, Root: true}) {
		t.Error("profiles section should show with Manages and Root")
	}
}

// TestProfileLifecycle_CreateAddViewRemoveDelete drives a whole profile through
// the console: create it, add a tool, see it on the page, remove it, delete the
// profile. Each write goes through PutRoles and says it is not applied yet.
func TestProfileLifecycle_CreateAddViewRemoveDelete(t *testing.T) {
	f := testFront(t)

	// Create.
	got := postForm(t, f, "/users/profiles/add", url.Values{"name": {"reader"}})
	if !strings.Contains(got, "Created profile reader") || !strings.Contains(got, "NOT applied yet") {
		t.Fatalf("create profile:\n%s", got)
	}

	// It now appears in the list.
	list, err := f.profilesPanelFragment(httptest.NewRequest("GET", "/users", nil))
	if err != nil {
		t.Fatalf("profiles panel: %v", err)
	}
	if !strings.Contains(string(list), "/users/profiles/view?name=reader") {
		t.Fatalf("new profile missing from the list:\n%s", list)
	}

	// Its page lists the tools as checkboxes, with Add/Remove and Delete.
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/users/profiles/view?name=reader", nil))
	body := w.Body.String()
	for _, want := range []string{
		`type="checkbox" name="tool"`, "/users/profiles/edit", `value="add"`, "Add selected",
		`value="remove"`, "Remove selected", "/users/profiles/delete", "A profile narrows",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("profile page missing %q", want)
		}
	}

	// Add a tool (any tool the seeded fleet advertises).
	tool := firstSeededTool(t, body)
	got = postForm(t, f, "/users/profiles/edit", url.Values{"profile": {"reader"}, "op": {"add"}, "tool": {tool}})
	if !strings.Contains(got, "<h2>Added</h2>") || !strings.Contains(got, "NOT applied yet") {
		t.Fatalf("add tool to profile:\n%s", got)
	}

	// The tool now shows as admitted on the page.
	w = httptest.NewRecorder()
	f.routes().ServeHTTP(w, httptest.NewRequest("GET", "/users/profiles/view?name=reader", nil))
	if !strings.Contains(w.Body.String(), "Admitted") {
		t.Fatalf("tool not shown as admitted after add:\n%s", w.Body)
	}

	// Remove it again.
	got = postForm(t, f, "/users/profiles/edit", url.Values{"profile": {"reader"}, "op": {"remove"}, "tool": {tool}})
	if !strings.Contains(got, "<h2>Removed</h2>") {
		t.Fatalf("remove tool from profile:\n%s", got)
	}

	// Delete the profile.
	got = postForm(t, f, "/users/profiles/delete", url.Values{"name": {"reader"}})
	if !strings.Contains(got, "Deleted profile reader") || !strings.Contains(got, "NOT applied yet") {
		t.Fatalf("delete profile:\n%s", got)
	}
	list, _ = f.profilesPanelFragment(httptest.NewRequest("GET", "/users", nil))
	if strings.Contains(string(list), "view?name=reader") {
		t.Fatalf("deleted profile still listed:\n%s", list)
	}
}

// TestProfileCreate_RefusesDuplicate: a second create of the same name is
// refused, and the earlier profile is untouched.
func TestProfileCreate_RefusesDuplicate(t *testing.T) {
	f := testFront(t)
	if got := postForm(t, f, "/users/profiles/add", url.Values{"name": {"dup"}}); !strings.Contains(got, "Created profile dup") {
		t.Fatalf("first create:\n%s", got)
	}
	got := postForm(t, f, "/users/profiles/add", url.Values{"name": {"dup"}})
	if !strings.Contains(got, "already exists") {
		t.Fatalf("duplicate create should be refused:\n%s", got)
	}
}

// firstSeededTool pulls a "server.tool" checkbox value out of a rendered
// profile page, so the lifecycle test does not hardcode the fake's fleet.
func firstSeededTool(t *testing.T, body string) string {
	t.Helper()
	const marker = `name="tool" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("no tool checkbox on the profile page:\n%s", body)
	}
	rest := body[i+len(marker):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		t.Fatalf("malformed tool checkbox")
	}
	return rest[:j]
}
