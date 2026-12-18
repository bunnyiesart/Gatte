//go:build !nofront

// Operator Console -- the "profile" subcommand: create and edit security
// containment profiles (design/adr/0069) from the command line, so an agent
// (which cannot drive the web console or the TUI) can configure them.
//
// It shares the comment-preserving roles-file editor (pkg/frontkit) with the
// web console and the TUI, so like them it is absent from a -tags nofront
// build (profile_nofront.go stands in there, pointing at `admin` and hand
// editing, the same as ui/tui do).
//
// It takes the SAME path the console takes: GET/PUT /v1/roles over the accounts
// socket, served by root (mcp-gateway admin -accounts), with the peer-cred and
// console_manages gate that path already enforces (design/adr/0040, 0054). It
// is not a weaker way in -- it is the console's way, scripted. Every write
// splices one entry into the roles file through pkg/frontkit (never regenerates
// it, so the ADR-0009 comments survive) and is validated server-side before it
// is kept. A write does NOT apply: run `mcp-gateway reload` after, exactly as
// the console's "NOT applied yet" notice says.

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
	"github.com/bunnyiesart/Gatte/pkg/frontkit"
)

func cmdProfile(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		profileUsageText(stderr)
		return exitCannotRun
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return profileList(rest, stdout, stderr)
	case "show":
		return profileShow(rest, stdout, stderr)
	case "add":
		return profileAdd(rest, stdout, stderr)
	case "edit":
		return profileEdit(rest, stdout, stderr)
	case "rm":
		return profileRemove(rest, stdout, stderr)
	case "-h", "--help", "help":
		profileUsageText(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown \"profile\" subcommand %q\n\n", sub)
		profileUsageText(stderr)
		return exitCannotRun
	}
}

func profileUsageText(w io.Writer) {
	fmt.Fprint(w, `Usage:
  mcp-gateway profile list   [-accounts-socket PATH] [-json]
  mcp-gateway profile show   [-accounts-socket PATH] [-json] NAME
  mcp-gateway profile add    [-accounts-socket PATH] NAME
  mcp-gateway profile edit   [-accounts-socket PATH] [-add TOOL ...] [-remove TOOL ...] NAME
  mcp-gateway profile rm     [-accounts-socket PATH] [-yes] NAME

A profile is a containment boundary a caller selects when it connects
(design/adr/0069): connecting to it serves only that profile's tools, and it
only ever narrows what the caller's roles already allow. Profiles live in the
roles file; these commands edit that file through the accounts socket, the same
path the web console uses, and validate before writing.

TOOL is a namespaced name, UPSTREAM.TOOL (for example logsearch.search). "edit"
takes -add and -remove any number of times; each tool is added to or removed
from the profile's [profile.grants]. A tool reached by a "*" grant over a
backend cannot be removed one at a time -- edit that grant in the file.

A write is NOT applied to the running gateway. Apply it with:
  mcp-gateway reload

The accounts socket is served by root (mcp-gateway admin -accounts). Run these
with sudo, or as a member of [admin] account_group when that socket is
delegated (design/adr/0040 §1), and the backend must have [admin]
console_manages on.

Exit codes: 0 ok, 1 ran and found a problem (no such profile, a refused edit,
nothing to do), 2 could not run (bad arguments, socket unreachable).
`)
}

// profileFlags builds a flag set carrying -accounts-socket, shared by every
// subcommand.
func profileFlags(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet("profile "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("accounts-socket", adminapi.DefaultAccountsSocket, "the management API's accounts socket")
	return fs, socket
}

// profileConnect opens the accounts-socket client and confirms it answers,
// with the same guidance ui prints when it cannot (design/adr/0040 §4). It is a
// var so a test can inject a client over a fake socket without the root-uid
// check NewAccounts enforces against a real socket.
var profileConnect = func(socket string, stderr io.Writer) (*adminapi.Client, context.Context, context.CancelFunc, bool) {
	acc := adminapi.NewAccounts(socket, adminapi.WithFront("cli"))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	if _, err := acc.WhoAmI(ctx); err != nil {
		cancel()
		fmt.Fprintf(stderr, "profile: cannot use the accounts socket at %s: %v\n\n"+
			"It is served by root (mcp-gateway admin -accounts). Run with sudo, or as a member of\n"+
			"[admin] account_group when that socket is delegated (design/adr/0040 §1).\n", socket, cliErrText(err))
		return nil, nil, nil, false
	}
	return acc, ctx, cancel, true
}

// notApplied is the reminder every write prints: the file changed, the running
// gateway did not.
const profileNotApplied = "Written to the roles file, NOT applied yet. Apply it with: mcp-gateway reload"

func profileList(args []string, stdout, stderr io.Writer) int {
	fs, socket := profileFlags("list", stderr)
	asJSON := fs.Bool("json", false, "print JSON instead of a plain list")
	if err := fs.Parse(args); err != nil {
		return exitCannotRun
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "profile list takes no arguments\n")
		return exitCannotRun
	}
	acc, ctx, cancel, ok := profileConnect(*socket, stderr)
	if !ok {
		return exitCannotRun
	}
	defer cancel()
	rt, err := acc.GetRoles(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "profile list: %v\n", cliErrText(err))
		return exitCannotRun
	}
	blocks := frontkit.ParseProfiles(rt.Text)
	if *asJSON {
		names := make([]string, 0, len(blocks))
		for _, b := range blocks {
			names = append(names, b.Name)
		}
		if err := opJSON(stdout, names); err != nil {
			fmt.Fprintf(stderr, "writing json: %v\n", err)
			return exitCannotRun
		}
		return exitOK
	}
	if len(blocks) == 0 {
		fmt.Fprintln(stdout, "No profiles. Create one with: mcp-gateway profile add NAME")
		return exitOK
	}
	for _, b := range blocks {
		fmt.Fprintf(stdout, "%s\t%d tool(s)\n", b.Name, profileToolTotal(b))
	}
	return exitOK
}

// profileToolTotal counts the tools a profile names explicitly: flat names plus
// named grant ids. A "*" grant is shown as a line, not a count.
func profileToolTotal(b frontkit.ProfileBlock) int {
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

func profileShow(args []string, stdout, stderr io.Writer) int {
	fs, socket := profileFlags("show", stderr)
	asJSON := fs.Bool("json", false, "print JSON instead of a plain listing")
	if err := fs.Parse(args); err != nil {
		return exitCannotRun
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "profile show takes exactly one argument: the profile name\n")
		return exitCannotRun
	}
	name := fs.Arg(0)
	acc, ctx, cancel, ok := profileConnect(*socket, stderr)
	if !ok {
		return exitCannotRun
	}
	defer cancel()
	rt, err := acc.GetRoles(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "profile show: %v\n", cliErrText(err))
		return exitCannotRun
	}
	b, found := frontkit.FindProfile(frontkit.ParseProfiles(rt.Text), name)
	if !found {
		fmt.Fprintf(stderr, "no profile named %q in %s\n", name, rt.Path)
		return exitProblem
	}
	if *asJSON {
		out := struct {
			Name   string              `json:"name"`
			Tools  []string            `json:"tools,omitempty"`
			Grants map[string][]string `json:"grants,omitempty"`
		}{b.Name, b.Tools, b.Grants}
		if err := opJSON(stdout, out); err != nil {
			fmt.Fprintf(stderr, "writing json: %v\n", err)
			return exitCannotRun
		}
		return exitOK
	}
	fmt.Fprintf(stdout, "profile %s\n", b.Name)
	for _, t := range b.Tools {
		fmt.Fprintf(stdout, "  %s\n", t)
	}
	for _, server := range sortedKeys(b.Grants) {
		for _, id := range b.Grants[server] {
			if id == frontkit.GrantAll {
				fmt.Fprintf(stdout, "  %s.* (every approved tool of %s)\n", server, server)
			} else {
				fmt.Fprintf(stdout, "  %s.%s\n", server, id)
			}
		}
	}
	if len(b.Tools) == 0 && len(b.Grants) == 0 {
		fmt.Fprintln(stdout, "  (no tools yet)")
	}
	return exitOK
}

func profileAdd(args []string, stdout, stderr io.Writer) int {
	fs, socket := profileFlags("add", stderr)
	if err := fs.Parse(args); err != nil {
		return exitCannotRun
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "profile add takes exactly one argument: the new profile name\n")
		return exitCannotRun
	}
	name := fs.Arg(0)
	acc, ctx, cancel, ok := profileConnect(*socket, stderr)
	if !ok {
		return exitCannotRun
	}
	defer cancel()
	rt, err := acc.GetRoles(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "profile add: %v\n", cliErrText(err))
		return exitCannotRun
	}
	text, st := frontkit.NewProfile(rt.Text, name)
	switch st {
	case frontkit.SpliceProfileExists:
		fmt.Fprintf(stderr, "a profile named %q already exists; nothing changed\n", name)
		return exitProblem
	case frontkit.SpliceBadName:
		fmt.Fprintf(stderr, "%q cannot be written as a profile name; choose another\n", name)
		return exitCannotRun
	case frontkit.SpliceUnsupported:
		fmt.Fprintf(stderr, "the roles file writes a profile in a form this command does not edit; add it by hand\n")
		return exitCannotRun
	case frontkit.SpliceChanged:
		// fall through to the write
	default:
		fmt.Fprintf(stderr, "nothing changed\n")
		return exitProblem
	}
	return profilePut(ctx, acc, text, fmt.Sprintf("Created profile %s.", name), stdout, stderr)
}

func profileEdit(args []string, stdout, stderr io.Writer) int {
	fs, socket := profileFlags("edit", stderr)
	var add, remove stringList
	fs.Var(&add, "add", "a namespaced tool (UPSTREAM.TOOL) to admit; repeatable")
	fs.Var(&remove, "remove", "a namespaced tool to stop admitting; repeatable")
	if err := fs.Parse(args); err != nil {
		return exitCannotRun
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "profile edit takes exactly one argument: the profile name\n")
		return exitCannotRun
	}
	if len(add) == 0 && len(remove) == 0 {
		fmt.Fprintf(stderr, "profile edit needs at least one -add or -remove\n")
		return exitCannotRun
	}
	name := fs.Arg(0)
	acc, ctx, cancel, ok := profileConnect(*socket, stderr)
	if !ok {
		return exitCannotRun
	}
	defer cancel()
	rt, err := acc.GetRoles(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "profile edit: %v\n", cliErrText(err))
		return exitCannotRun
	}
	text := rt.Text
	var changed, refused []string
	// Removals first, then additions, so "-remove x -add x" ends admitting x.
	for _, ns := range remove {
		server, tool, ok := strings.Cut(ns, ".")
		if !ok || server == "" || tool == "" {
			refused = append(refused, ns+": not a namespaced UPSTREAM.TOOL name")
			continue
		}
		next, st := frontkit.RemoveToolFromProfile(text, name, server, tool)
		switch st {
		case frontkit.SpliceChanged:
			text = next
			changed = append(changed, "removed "+ns)
		case frontkit.SpliceNoProfile:
			fmt.Fprintf(stderr, "no profile named %q in %s\n", name, rt.Path)
			return exitProblem
		case frontkit.SpliceAlready:
			refused = append(refused, ns+": was not admitted")
		case frontkit.SpliceWildcard:
			refused = append(refused, ns+`: admitted by a "*" grant over `+server+"; edit that grant in the file")
		}
	}
	for _, ns := range add {
		server, tool, ok := strings.Cut(ns, ".")
		if !ok || server == "" || tool == "" {
			refused = append(refused, ns+": not a namespaced UPSTREAM.TOOL name")
			continue
		}
		next, st := frontkit.AddToolToProfile(text, name, server, tool)
		switch st {
		case frontkit.SpliceChanged:
			text = next
			changed = append(changed, "added "+ns)
		case frontkit.SpliceNoProfile:
			fmt.Fprintf(stderr, "no profile named %q in %s\n", name, rt.Path)
			return exitProblem
		case frontkit.SpliceAlready:
			refused = append(refused, ns+": already admitted")
		case frontkit.SpliceWildcard:
			refused = append(refused, ns+`: already admitted by a "*" grant over `+server)
		}
	}
	for _, r := range refused {
		fmt.Fprintf(stderr, "skipped %s\n", r)
	}
	if len(changed) == 0 {
		fmt.Fprintf(stderr, "nothing changed for profile %s\n", name)
		return exitProblem
	}
	return profilePut(ctx, acc, text, fmt.Sprintf("Profile %s: %s.", name, strings.Join(changed, ", ")), stdout, stderr)
}

func profileRemove(args []string, stdout, stderr io.Writer) int {
	fs, socket := profileFlags("rm", stderr)
	yes := fs.Bool("yes", false, "delete without the interactive confirmation")
	if err := fs.Parse(args); err != nil {
		return exitCannotRun
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "profile rm takes exactly one argument: the profile name\n")
		return exitCannotRun
	}
	name := fs.Arg(0)
	if !*yes {
		fmt.Fprintf(stderr, "Refusing to delete profile %q without -yes.\n"+
			"A caller connecting to it is refused until it is recreated. Re-run with -yes to delete.\n", name)
		return exitCannotRun
	}
	acc, ctx, cancel, ok := profileConnect(*socket, stderr)
	if !ok {
		return exitCannotRun
	}
	defer cancel()
	rt, err := acc.GetRoles(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "profile rm: %v\n", cliErrText(err))
		return exitCannotRun
	}
	text, st := frontkit.DeleteProfile(rt.Text, name)
	switch st {
	case frontkit.SpliceNoProfile:
		fmt.Fprintf(stderr, "no profile named %q in %s\n", name, rt.Path)
		return exitProblem
	case frontkit.SpliceUnsupported:
		fmt.Fprintf(stderr, "the roles file writes this profile in a form this command does not edit; remove it by hand\n")
		return exitCannotRun
	case frontkit.SpliceChanged:
		// fall through to the write
	default:
		fmt.Fprintf(stderr, "nothing changed\n")
		return exitProblem
	}
	return profilePut(ctx, acc, text, fmt.Sprintf("Deleted profile %s.", name), stdout, stderr)
}

// profilePut writes the edited roles text and prints the done line and the
// not-applied reminder. A write the server refuses (its validation) keeps the
// previous file and is reported.
func profilePut(ctx context.Context, acc *adminapi.Client, text, done string, stdout, stderr io.Writer) int {
	res, err := acc.PutRoles(ctx, text)
	if err != nil {
		fmt.Fprintf(stderr, "not written: %v\n", cliErrText(err))
		return exitProblem
	}
	fmt.Fprintln(stdout, done)
	if res.SHA256 != "" {
		fmt.Fprintf(stdout, "%s\n", res.SHA256)
	}
	fmt.Fprintln(stdout, profileNotApplied)
	return exitOK
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// sortedKeys returns the keys of m, sorted, so output is stable.
func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
