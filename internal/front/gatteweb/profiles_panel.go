package gatteweb

// The Profiles section of the Users tab (design/adr/0069): a list of the
// containment profiles, a New-profile page, each profile opening a page with
// the tools as checkboxes grouped by backend (Add selected / Remove selected),
// and a Delete. It is a Tab-2 slice -- it self-registers a UsersSection and
// mounts its own routes (reg_profiles_panel.go), and never touches the Users
// shell.
//
// It mirrors the Roles section (roles_panel.go) and shares its gates and its
// write-does-not-apply rule: it reads the roles file (GetRoles) and the tools
// (ListTools), writes by splicing [[profile]] entries into the roles text
// (pkg/frontkit) and stores it through PutRoles, once per action, which
// validates before it keeps it. A reload on the Servers tab applies it
// (design/adr/0054 §3), so a result page prompts for that reload.
//
// A profile is simpler than a role: no non_read, no sensitive/safe split, no
// group mapping (design/adr/0069). It only narrows what a caller's roles
// already allow, so the matrix just shows which tools the profile admits; every
// add goes to [profile.grants]. Creating and deleting a profile are first-class
// here, which roles do not have: a profile is a recorte an operator composes
// and discards.

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
	"github.com/bunnyiesart/Gatte/pkg/frontkit"
)

// ---- the profile list (the Users tab section)

type profilesListData struct {
	Base     string
	Loaded   bool
	Profiles []profileRow
	Problem  string
}

// profileRow is one profile as the list shows it. Tools counts the tools the
// profile admits, which is what its page offers to change.
type profileRow struct {
	Name, Href string
	Tools      int
}

// profilesView is what both the list and a profile page read: the roles file
// parsed for its [[profile]] blocks, and the tools by backend.
type profilesView struct {
	file    adminapi.RolesText
	blocks  []frontkit.ProfileBlock
	servers []toolServer
}

func (f *Front) readProfiles(ctx context.Context) (profilesView, error) {
	var v profilesView
	file, err := f.acc.GetRoles(ctx)
	if err != nil {
		return v, err
	}
	tools, err := f.op.ListTools(ctx, "", "")
	if err != nil {
		return v, err
	}
	v.file, v.blocks, v.servers = file, frontkit.ParseProfiles(file.Text), serversFrom(tools.Tools)
	return v, nil
}

// profilesPanelFragment renders the profile list for the Users page. It is the
// UsersSection's Render.
func (f *Front) profilesPanelFragment(r *http.Request) (template.HTML, error) {
	d := profilesListData{Base: f.kit.Base()}
	if f.acc == nil {
		d.Problem = "The roles file is read through the accounts socket, which this console was started without."
		return f.renderFragment("profiles_panel", d)
	}
	v, err := f.readProfiles(r.Context())
	if err != nil {
		d.Problem = errText(err)
		return f.renderFragment("profiles_panel", d)
	}
	d.Loaded = true
	for _, b := range v.blocks {
		row := profileRow{Name: b.Name, Href: profileBack(b.Name)}
		for _, s := range v.servers {
			for _, t := range s.Tools {
				if b.Cover(t.Server, t.Tool).Covered {
					row.Tools++
				}
			}
		}
		d.Profiles = append(d.Profiles, row)
	}
	return f.renderFragment("profiles_panel", d)
}

// profileBack is a profile page's path under the console base. The name is a
// query parameter, not a path segment, for the same reason a role's is.
func profileBack(name string) string { return "/users/profiles/view?name=" + url.QueryEscape(name) }

// ---- a profile page

type profilePageData struct {
	Name     string
	Found    bool
	Servers  []toolServer
	FilePath string
}

func (f *Front) profilePage(w http.ResponseWriter, r *http.Request) {
	if !f.managed(w, r, true) {
		return
	}
	name := r.URL.Query().Get("name")
	v, err := f.readProfiles(r.Context())
	if err != nil {
		f.render(w, r, "profile", name, page{Nav: "users", Data: profilePageData{Name: name}, Error: errText(err)})
		return
	}
	b, found := frontkit.FindProfile(v.blocks, name)
	d := profilePageData{Name: name, Found: found, FilePath: v.file.Path}
	for _, s := range v.servers {
		ts := toolServer{Name: s.Name}
		for _, t := range s.Tools {
			t.How = b.Cover(t.Server, t.Tool).How
			ts.Tools = append(ts.Tools, t)
		}
		d.Servers = append(d.Servers, ts)
	}
	f.render(w, r, "profile", name, page{Nav: "users", Data: d})
}

// ---- the actions

// profileNewPage shows the small form that names a new profile, on the shared
// confirm interstitial (one field, one button).
func (f *Front) profileNewPage(w http.ResponseWriter, r *http.Request) {
	if !f.managed(w, r, true) {
		return
	}
	f.confirm(w, r, "users", "New profile", confirmView{
		Back:      f.kit.Base() + "/users",
		BackLabel: "Users",
		Lead:      "Name the profile. It admits nothing until you add tools to it, and it only narrows what a caller's roles already allow.",
		Action:    f.kit.Base() + "/users/profiles/add",
		Fields:    []confirmField{{Name: "name", Label: "Profile name", Placeholder: "read-only", Mono: true}},
		Button:    "Create",
		Caption:   "Written to the roles file, not applied until you reload on the Servers tab.",
	})
}

// profileNew creates an empty [[profile]] and writes the file (does not apply).
func (f *Front) profileNew(w http.ResponseWriter, r *http.Request) {
	if !f.managed(w, r, true) {
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	title := "New profile " + visible(name)
	if name == "" {
		f.showResult(w, r, "users", title, "/users/profiles/new", refused("Nothing changed: name the profile."))
		return
	}
	cur, err := f.acc.GetRoles(r.Context())
	if err != nil {
		f.showResult(w, r, "users", title, "/users", refused("The roles file could not be read: "+firstLine(errText(err))))
		return
	}
	text, st := frontkit.NewProfile(cur.Text, name)
	switch st {
	case frontkit.SpliceProfileExists:
		f.showResult(w, r, "users", title, profileBack(name), refused("Nothing changed: a profile named "+visible(name)+" already exists."))
		return
	case frontkit.SpliceBadName:
		f.showResult(w, r, "users", title, "/users/profiles/new", refused("That name cannot be written to the file; choose another."))
		return
	case frontkit.SpliceUnsupported:
		f.showResult(w, r, "users", title, "/users", refused("The roles file writes a profile in a form this console does not edit; add it by hand."))
		return
	case frontkit.SpliceChanged:
		// fall through to the write
	default:
		f.showResult(w, r, "users", title, "/users", refused("Nothing changed."))
		return
	}
	put, err := f.acc.PutRoles(r.Context(), text)
	if err != nil {
		f.showResult(w, r, "users", title, "/users/profiles/new", refused("Not written: "+firstLine(errText(err))))
		return
	}
	res := result{OK: true, Summary: notApplied, Output: "Created profile " + visible(name) + "\n"}
	if put.SHA256 != "" {
		res.Output += "sha256:" + put.SHA256 + "\n"
	}
	res.Output += notApplied
	f.showResult(w, r, "users", title, profileBack(name), res)
}

// profilesEdit adds or removes the selected tools for one profile: each edit is
// applied in order to the roles text, the result written once. A tool an edit
// refuses is listed and the others kept; the text is validated as a whole, so
// if it would not load nothing is written.
func (f *Front) profilesEdit(w http.ResponseWriter, r *http.Request) {
	if !f.managed(w, r, true) {
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("profile"))
	op := r.PostForm.Get("op")
	selected := r.PostForm["tool"]
	title := profileOpTitle(op) + " for " + visible(name)
	back := "/users"
	if name != "" {
		back = profileBack(name)
	}
	if name == "" || (op != "add" && op != "remove") {
		f.showResult(w, r, "users", title, back, refused("Nothing changed: choose a profile and an action."))
		return
	}
	if len(selected) == 0 {
		f.showResult(w, r, "users", title, back, refused("Nothing changed: no tool selected."))
		return
	}
	list, err := f.op.ListTools(r.Context(), "", "")
	if err != nil {
		f.showResult(w, r, "users", title, back, refused("The tools could not be read: "+firstLine(errText(err))))
		return
	}
	known := map[string]bool{}
	for _, t := range list.Tools {
		known[t.Server+"."+t.Tool] = true
	}
	cur, err := f.acc.GetRoles(r.Context())
	if err != nil {
		f.showResult(w, r, "users", title, back, refused("The roles file could not be read: "+firstLine(errText(err))))
		return
	}

	text := cur.Text
	var changed, unchanged, refusals []string
	seen := map[string]bool{}
	for _, ns := range selected {
		ns = strings.TrimSpace(ns)
		if seen[ns] {
			continue
		}
		seen[ns] = true
		server, tool, ok := strings.Cut(ns, ".")
		if !ok || !known[ns] {
			refusals = append(refusals, visible(ns)+": no such tool")
			continue
		}
		var next string
		var st frontkit.SpliceStatus
		if op == "remove" {
			next, st = frontkit.RemoveToolFromProfile(text, name, server, tool)
		} else {
			next, st = frontkit.AddToolToProfile(text, name, server, tool)
		}
		switch st {
		case frontkit.SpliceNoProfile:
			f.showResult(w, r, "users", title, "/users", refused("Nothing changed: no [[profile]] named "+visible(name)+" in the roles file."))
			return
		case frontkit.SpliceChanged:
			text = next
			changed = append(changed, visible(ns))
		case frontkit.SpliceAlready:
			unchanged = append(unchanged, visible(ns))
		case frontkit.SpliceWildcard:
			if op == "add" {
				unchanged = append(unchanged, visible(ns)+" (admitted by *)")
			} else {
				refusals = append(refusals, visible(ns)+": admitted by a \"*\" grant over "+visible(server)+"; edit that grant in the roles file")
			}
		}
	}
	f.showResult(w, r, "users", title, back, f.writeProfileEdits(r.Context(), op, text, changed, unchanged, refusals))
}

// writeProfileEdits stores the edited text once, when anything changed, and
// builds the result page listing every selected tool's outcome.
func (f *Front) writeProfileEdits(ctx context.Context, op, text string, changed, unchanged, refusals []string) result {
	done := "Added"
	if op == "remove" {
		done = "Removed"
	}
	res := result{OK: len(changed) > 0 || len(refusals) == 0}
	switch {
	case len(changed) > 0:
		put, err := f.acc.PutRoles(ctx, text)
		if err != nil {
			res.OK, res.Summary, done = false, "Not written: "+firstLine(errText(err)), "Not written"
		} else {
			res.Summary = notApplied
			if put.SHA256 != "" {
				res.Output = "sha256:" + put.SHA256 + "\n"
			}
		}
	case len(refusals) > 0:
		res.Summary = "Nothing written."
	default:
		res.Summary = "No change."
	}
	for _, l := range []resultList{{done, changed}, {"No change", unchanged}, {"Refused", refusals}} {
		if len(l.Items) > 0 {
			res.Lists = append(res.Lists, l)
			res.Output += l.Title + ": " + strings.Join(l.Items, "; ") + "\n"
		}
	}
	res.Output += res.Summary
	return res
}

// profileDeleteConfirm is the one page between Delete and the write, on the
// shared confirm interstitial.
func (f *Front) profileDeleteConfirm(w http.ResponseWriter, r *http.Request) {
	if !f.managed(w, r, true) {
		return
	}
	name := r.URL.Query().Get("name")
	f.confirm(w, r, "users", "Delete profile "+visible(name), confirmView{
		Back:      f.kit.Base() + profileBack(name),
		BackLabel: name,
		Lead:      "Delete the profile " + visible(name) + ". A caller connecting to it is refused until it is recreated; the roles and tools it narrowed are untouched.",
		Action:    f.kit.Base() + "/users/profiles/delete",
		Hidden:    []confirmHidden{{Name: "name", Value: name}},
		Button:    "Delete profile",
		Danger:    true,
		Caption:   "Written to the roles file, not applied until you reload on the Servers tab.",
	})
}

// profileDelete removes the [[profile]] block and writes the file (does not
// apply).
func (f *Front) profileDelete(w http.ResponseWriter, r *http.Request) {
	if !f.managed(w, r, true) {
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	title := "Delete profile " + visible(name)
	if name == "" {
		f.showResult(w, r, "users", title, "/users", refused("Nothing changed: no profile named."))
		return
	}
	cur, err := f.acc.GetRoles(r.Context())
	if err != nil {
		f.showResult(w, r, "users", title, "/users", refused("The roles file could not be read: "+firstLine(errText(err))))
		return
	}
	text, st := frontkit.DeleteProfile(cur.Text, name)
	switch st {
	case frontkit.SpliceNoProfile:
		f.showResult(w, r, "users", title, "/users", refused("Nothing changed: no [[profile]] named "+visible(name)+" in the roles file."))
		return
	case frontkit.SpliceUnsupported:
		f.showResult(w, r, "users", title, "/users", refused("The roles file writes this profile in a form this console does not edit; remove it by hand."))
		return
	case frontkit.SpliceChanged:
		// fall through
	default:
		f.showResult(w, r, "users", title, "/users", refused("Nothing changed."))
		return
	}
	put, err := f.acc.PutRoles(r.Context(), text)
	if err != nil {
		f.showResult(w, r, "users", title, profileBack(name), refused("Not written: "+firstLine(errText(err))))
		return
	}
	res := result{OK: true, Summary: notApplied, Output: "Deleted profile " + visible(name) + "\n"}
	if put.SHA256 != "" {
		res.Output += "sha256:" + put.SHA256 + "\n"
	}
	res.Output += notApplied
	f.showResult(w, r, "users", title, "/users", res)
}

func profileOpTitle(op string) string {
	if op == "remove" {
		return "Remove"
	}
	return "Add"
}
