package gattetui

// Profiles, a section of the Users tab (design/adr/0069). With the managing
// console and the accounts socket it lists the containment profiles and edits
// them -- create, add or remove a tool, delete -- by splicing the one entry it
// changes into the roles file (pkg/frontkit), so the comments of design/adr/0009
// survive and PutRoles validates before keeping it. Writing does not apply: the
// front asks whether to reload right after. Without the accounts socket the
// section is a read-only note: profiles live in the roles file, which only that
// socket reads.
//
// It mirrors the Roles section (roles.go) and reuses its selection type and its
// putRoles. A profile is simpler: no non_read, no sensitive split, no groups --
// it only narrows what a caller's roles already allow -- and it can be created
// and deleted, which roles here cannot.

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bunnyiesart/Gatte/pkg/frontkit"
)

func init() {
	registerUsersSection(UsersSection{ID: "profiles", Order: 30, Rows: profilesSection})
}

var profileCols = []int{22, 8}

func profilesSection(e env) ([]row, error) {
	rows := []row{heading("Profiles")}
	if !managesAndRoot(e.caps()) {
		return append(rows, textRow(stDim.Render("Read-only: profiles live in the roles file, which needs console_manages and -manage-users to read."))), nil
	}
	rt, err := e.acc.GetRoles(ctx())
	if err != nil {
		return append(rows, textRow(stBad.Render("The roles file could not be read: "+vis(errText(err))))), nil
	}
	rows = append(rows, textRow(stDim.Render(vis(rt.Path)+"  "+vis(rt.SHA256))))
	rows = append(rows, row{text: stDim.Render("New profile"), actions: []action{{key: "n", label: "new", run: func() tea.Cmd {
		return ask("New profile name", "", func(name string) tea.Cmd {
			return do(func() result { return newProfile(e, name) })
		})
	}}}})
	blocks := frontkit.ParseProfiles(rt.Text)
	rows = append(rows, textRow(stDim.Render(cols(profileCols, "PROFILE", "TOOLS"))))
	if len(blocks) == 0 {
		return append(rows, textRow(stDim.Render("No profiles. A profile serves a connection only its own tools."))), nil
	}
	for _, b := range blocks {
		name := b.Name
		line := cols(profileCols, vis(name), fmt.Sprint(profileToolCount(b)))
		rows = append(rows, row{text: line, actions: []action{{key: "enter", label: "open", run: func() tea.Cmd { return push(profilePage(name)) }}}})
	}
	return rows, nil
}

// profileToolCount is how many of the fleet's tools the profile admits by a
// named grant or flat name; a "*" grant is not expanded, so it counts the
// explicit entries, which is what the page lets the operator change.
func profileToolCount(b frontkit.ProfileBlock) int {
	n := len(b.Tools)
	for _, ids := range b.Grants {
		for _, id := range ids {
			if id != frontkit.GrantAll {
				n++
			}
		}
	}
	return n
}

// ---- one profile: every tool, whether the profile admits it, a checkbox to
// add or remove several at once, and delete

func profilePage(name string) *page {
	sel := &selection{on: map[string]bool{}}
	return newPage(vis(name), func(e env) content { return fillProfile(e, name, sel) })
}

func fillProfile(e env, name string, sel *selection) content {
	var c content
	rt, err := e.acc.GetRoles(ctx())
	if err != nil {
		c.problems = append(c.problems, errText(err))
		return c
	}
	b, ok := frontkit.FindProfile(frontkit.ParseProfiles(rt.Text), name)
	if !ok {
		c.problems = append(c.problems, "No [[profile]] named "+vis(name)+" in "+vis(rt.Path)+".")
		return c
	}
	tools, err := e.op.ListTools(ctx(), "", "")
	if err != nil {
		c.problems = append(c.problems, errText(err))
	}
	c.rows = append(c.rows, heading(vis(name)),
		textRow(stDim.Render("Served only to a caller whose roles also allow the tool.")), blank(),
		textRow(stDim.Render(cols([]int{40}, "    TOOL", "ADMITTED"))))
	apply := func(op, cursor string) tea.Cmd {
		picked := sel.pick(tools.Tools, cursor)
		verb := map[string]string{"add": "Add", "remove": "Remove"}[op]
		q := fmt.Sprintf("%s %d tool(s) in %s?", verb, len(picked), vis(name))
		if len(picked) == 1 {
			q = fmt.Sprintf("%s %s in %s?", verb, vis(picked[0]), vis(name))
		}
		return confirm(q, func() tea.Cmd {
			return do(func() result { return editProfileGrants(e, name, picked, op, sel) })
		})
	}
	for _, t := range tools.Tools {
		cov := b.Cover(t.Server, t.Tool)
		admitted := stDim.Render("no")
		switch cov.How {
		case "explicit", "grant":
			admitted = stOK.Render("yes")
		case "wildcard":
			admitted = stOK.Render("yes") + stDim.Render(`  "*" over `+vis(t.Server))
		}
		ns := t.Server + "." + t.Tool
		c.rows = append(c.rows, row{
			text:    cols([]int{36}, vis(ns), admitted),
			checked: func() bool { return sel.has(ns) },
			actions: []action{
				{key: "space", label: "select", run: func() tea.Cmd { sel.toggle(ns); return nil }},
				{key: "a", label: "add", run: func() tea.Cmd { return apply("add", ns) }},
				{key: "r", label: "remove", run: func() tea.Cmd { return apply("remove", ns) }},
			},
		})
	}
	c.actions = append(c.actions, action{key: "d", label: "delete profile", run: func() tea.Cmd {
		return confirm("Delete the profile "+vis(name)+"? A caller connecting to it is refused until it is recreated.", func() tea.Cmd {
			return do(func() result { return deleteProfile(e, name) })
		})
	}})
	return c
}

// newProfile creates an empty [[profile]] and writes the file (does not apply).
func newProfile(e env, name string) result {
	cur, err := e.acc.GetRoles(ctx())
	if err != nil {
		return refused("The roles file could not be read: " + firstLine(errText(err)))
	}
	text, st := frontkit.NewProfile(cur.Text, name)
	switch st {
	case frontkit.SpliceProfileExists:
		return refused("Nothing changed: a profile named " + name + " already exists.")
	case frontkit.SpliceBadName:
		return refused("That name cannot be written to the file; choose another.")
	case frontkit.SpliceUnsupported:
		return refused("The roles file writes a profile in a form this console does not edit; add it by hand.")
	case frontkit.SpliceChanged:
		return putRoles(e, text, "Created profile "+name+".")
	}
	return refused("Nothing changed.")
}

// editProfileGrants adds or removes each tool in one profile on one copy of the
// roles file, then writes it once.
func editProfileGrants(e env, name string, picked []string, op string, sel *selection) result {
	list, err := e.op.ListTools(ctx(), "", "")
	if err != nil {
		return refused("The tools could not be read: " + firstLine(errText(err)))
	}
	known := map[string]bool{}
	for _, t := range list.Tools {
		known[t.Server+"."+t.Tool] = true
	}
	cur, err := e.acc.GetRoles(ctx())
	if err != nil {
		return refused("The roles file could not be read: " + firstLine(errText(err)))
	}
	text := cur.Text
	var done, already, notes []string
	for _, ns := range picked {
		server, tool, ok := strings.Cut(ns, ".")
		if !ok || !known[ns] {
			notes = append(notes, "Not changed: no tool "+ns+" is known.")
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
		case frontkit.SpliceChanged:
			text = next
			done = append(done, ns)
		case frontkit.SpliceAlready:
			already = append(already, ns)
		case frontkit.SpliceNoProfile:
			return refused("Nothing changed: no [[profile]] named " + name + ".")
		case frontkit.SpliceWildcard:
			notes = append(notes, "Not changed: "+ns+` is admitted through "*" over `+server+"; edit that grant in the roles file.")
		}
	}
	verb := map[string]string{"add": "Added", "remove": "Removed"}[op]
	var out []string
	if len(done) > 0 {
		out = append(out, verb+": "+strings.Join(done, ", "))
	}
	if len(already) > 0 {
		out = append(out, map[string]string{"add": "Already in: ", "remove": "Already out: "}[op]+strings.Join(already, ", "))
	}
	out = append(out, notes...)
	summary := fmt.Sprintf("%s %d, already set %d, refused %d in %s.", verb, len(done), len(already), len(notes), name)
	if len(done) == 0 {
		return result{ok: len(notes) == 0, summary: summary, output: out}
	}
	r := putRoles(e, text, summary)
	r.output = append(out, r.output...)
	if r.ok {
		sel.clear()
	}
	return r
}

// deleteProfile removes the [[profile]] block and writes the file.
func deleteProfile(e env, name string) result {
	cur, err := e.acc.GetRoles(ctx())
	if err != nil {
		return refused("The roles file could not be read: " + firstLine(errText(err)))
	}
	text, st := frontkit.DeleteProfile(cur.Text, name)
	switch st {
	case frontkit.SpliceNoProfile:
		return refused("Nothing changed: no [[profile]] named " + name + ".")
	case frontkit.SpliceUnsupported:
		return refused("The roles file writes this profile in a form this console does not edit; remove it by hand.")
	case frontkit.SpliceChanged:
		return putRoles(e, text, "Deleted profile "+name+".")
	}
	return refused("Nothing changed.")
}
