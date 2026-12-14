// Operator Console -- the "catalog" subcommand: import a Docker MCP catalog
// entry as a Gatte-managed oci upstream (design/adr/0067).
//
// This is the first, server-only slice. A catalog entry of `type: server` is
// qualified, its ref grammar-checked, its tag resolved to an INDEX digest and
// pinned, and -- on `--yes`, after the operator sees the exact entry -- it is
// written through the SAME register path a hand-written oci entry takes
// (validateEntry + credentialedStdioRefusal + Register), left UNSIGNED. The
// operator signs it next with `sign NAME`, and that signature -- the
// gateway's own key (design/adr/0010) -- is the anchor that holds the entry,
// since the mcp/ images carry no verifiable origin signature (ADR-0067
// §Verificação empírica). Origin verification is best-effort and never a gate.
//
// Deferred in this first slice (ADR-0067 §4 point 6): the origin state is
// DISPLAYED to the operator before the confirmation gate, not yet persisted as
// the signed canonical field the ADR specifies. It is safe to defer because
// today the state is always "no origin signature" (no opt-in anchor exists and
// no mcp/ image carries a verifiable signature), so there is no "verified"
// marker that a direct SQLite write could launder, and nothing is appended to
// signer.Canonical -- existing oci signatures still verify byte-for-byte. The
// append-only signed field lands in the follow-up PR that can first make
// verification ever return "verified"; see DEVELOPMENT-LOG.md and the ADR's
// §Impl bullet. Until then the ADR's "registra o estado" is read as "exibe o
// estado" for this slice.
//
// What this does NOT do: it does not sign (that is the operator's second,
// deliberate step), it writes nothing without --yes, and it has no console
// surface -- the console import is a later slice (ADR-0067 §5). The catalog
// fetch and the index resolve are injected ports (internal/catalog), so the
// tests run with a fixture catalog and a fake resolver: no network, no
// skopeo, no podman.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bunnyiesart/Gatte/internal/catalog"
)

// catalogDeps are the two injected ports the catalog commands drive: where
// the catalog.yaml comes from and how a tag is resolved to an index digest.
// A struct so catalog_test.go can hand the run* functions fakes.
type catalogDeps struct {
	source   catalog.CatalogSource
	resolver catalog.IndexResolver
}

// cmdCatalog implements "mcp-gateway catalog": search, list, show and import
// Docker MCP catalog entries as oci upstreams.
func cmdCatalog(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		catalogUsage(stderr)
		return exitCannotRun
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "search":
		return catalogSearch(rest, stdout, stderr)
	case "list":
		return catalogList(rest, stdout, stderr)
	case "show":
		return catalogShow(rest, stdout, stderr)
	case "import":
		return catalogImport(rest, stdout, stderr)
	case "-h", "--help", "help":
		catalogUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown \"catalog\" subcommand %q\n\n", sub)
		catalogUsage(stderr)
		return exitCannotRun
	}
}

func catalogUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  mcp-gateway catalog list   [-catalog-file FILE | -catalog-url URL]
  mcp-gateway catalog search [-catalog-file FILE | -catalog-url URL] TERM
  mcp-gateway catalog show   [-catalog-file FILE | -catalog-url URL] [-skopeo PATH] NAME
  mcp-gateway catalog import [-config FILE] [-catalog-file FILE | -catalog-url URL]
                             [-skopeo PATH] [-yes] NAME

"catalog" imports an entry of the Docker MCP catalog as a Gatte-managed oci
upstream (design/adr/0067). Only "type: server" entries are importable; a
remote entry is the "gatte remote add" path (design/adr/0058), and a poci
entry has no oci equivalent. An entry needing a command override, per-host
egress (allowHosts), or host-path volumes is refused with the reason -- the
oci contract does not express them (volumes wait for design/adr/0068).

"catalog list" and "catalog search" fetch the catalog and list its server
entries; they write nothing. "catalog show" also resolves the index digest
and prints what maps and what is refused, and the origin state. "catalog
import" qualifies and grammar-checks the ref, resolves the manifest-list
(index) digest and pins it -- a tag is never written -- prints the exact oci
entry it will register, and writes it only on -yes, through the same path a
hand-written oci entry takes. It leaves the entry UNSIGNED: run "sign NAME"
next, which is the signature that holds the entry.

The ref is treated as hostile input: it is fully qualified against a fixed
default registry (never the host's search list), anchored to docker.io/mcp/ by
exact registry and org, grammar-checked (no leading dash, no whitespace, no
shell metacharacter, no hidden characters), and passed to skopeo after a "--"
separator. Origin-signature verification is best-effort: today the mcp/ images
carry none, so import shows "no origin signature" and proceeds, held by the
digest pin and the gateway's own signature. (In this first slice the origin
state is displayed only; persisting it as the signed canonical field of
design/adr/0067 §4 point 6 is deferred to a follow-up -- see that ADR's §Impl.)

-catalog-file reads a catalog.yaml already on disk (no egress); otherwise the
public catalog is fetched over HTTPS. -skopeo points at a skopeo outside PATH.
Importing needs skopeo and egress at operation time, and runs on a host with
podman (design/adr/0065 §5); the published image carries neither.

Exit codes: 0 ok, 1 ran and found a problem, 2 could not run.
`)
}

// catalogSource builds the CatalogSource for a subcommand from its flags: a
// local file when -catalog-file is set, otherwise the public HTTPS catalog.
func catalogSource(file, url string) catalog.CatalogSource {
	if file != "" {
		return catalog.NewFileCatalog(file)
	}
	return catalog.NewHTTPSCatalog(url)
}

// catalogContext is the context the catalog commands fetch and resolve under:
// a foreground, single-shot operator action, cancelled by Ctrl-C, not by a
// deadline invented here (as opEnv.ctx is).
func catalogContext() context.Context { return context.Background() }

// fetchCatalog fetches and parses the catalog, reporting either failure to
// stderr. The bool is false when the command should stop.
func fetchCatalog(deps catalogDeps, stderr io.Writer) (*catalog.Catalog, bool) {
	data, err := deps.source.Fetch(catalogContext())
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return nil, false
	}
	cat, err := catalog.Parse(data)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return nil, false
	}
	return cat, true
}

// catalogList lists the server entries.
func catalogList(args []string, stdout, stderr io.Writer) int {
	fs, _ := opFlagSet("catalog list", stderr)
	file := fs.String("catalog-file", "", "read catalog.yaml from this local path instead of fetching it")
	url := fs.String("catalog-url", "", "fetch the catalog from this URL (default: the public Docker MCP catalog)")
	if code, ok := opParse(fs, args, stdout, stderr, catalogUsage); !ok {
		return code
	}
	if !opNoArgs(fs, stderr, catalogUsage) {
		return exitCannotRun
	}
	return runCatalogList(catalogDeps{source: catalogSource(*file, *url)}, "", stdout, stderr)
}

// catalogSearch lists the server entries whose name or description contains
// TERM.
func catalogSearch(args []string, stdout, stderr io.Writer) int {
	fs, _ := opFlagSet("catalog search", stderr)
	file := fs.String("catalog-file", "", "read catalog.yaml from this local path instead of fetching it")
	url := fs.String("catalog-url", "", "fetch the catalog from this URL (default: the public Docker MCP catalog)")
	if code, ok := opParse(fs, args, stdout, stderr, catalogUsage); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "search takes exactly one argument: the term to match\n\n")
		catalogUsage(stderr)
		return exitCannotRun
	}
	return runCatalogList(catalogDeps{source: catalogSource(*file, *url)}, fs.Arg(0), stdout, stderr)
}

// runCatalogList prints the server entries, optionally filtered by term
// (a case-insensitive match on the name). Read-only: no database, no resolve.
func runCatalogList(deps catalogDeps, term string, stdout, stderr io.Writer) int {
	cat, ok := fetchCatalog(deps, stderr)
	if !ok {
		return exitCannotRun
	}
	names := cat.ServerNames()
	if term != "" {
		filtered := names[:0:0]
		for _, n := range names {
			if strings.Contains(strings.ToLower(n), strings.ToLower(term)) {
				filtered = append(filtered, n)
			}
		}
		names = filtered
	}
	if len(names) == 0 {
		fmt.Fprintf(stdout, "No importable (type: server) catalog entries%s.\n", termNote(term))
		return exitProblem
	}
	tw := opTable(stdout)
	fmt.Fprintln(tw, "NAME\tIMAGE (TAG)")
	for _, n := range names {
		entry, _ := cat.Lookup(n)
		fmt.Fprintf(tw, "%s\t%s\n", n, opDash(entry.Image))
	}
	if !opFlushTable(tw, stderr) {
		return exitProblem
	}
	fmt.Fprintf(stdout, "\n%d importable %s%s. The image shown is a TAG; `catalog import NAME`\nresolves and pins its index digest. Review one with `catalog show NAME`.\n",
		len(names), opPlural(len(names), "entry", "entries"), termNote(term))
	return exitOK
}

func termNote(term string) string {
	if term == "" {
		return ""
	}
	return fmt.Sprintf(" matching %q", term)
}

// catalogShow resolves and prints one entry's mapping and refusals.
func catalogShow(args []string, stdout, stderr io.Writer) int {
	fs, _ := opFlagSet("catalog show", stderr)
	file := fs.String("catalog-file", "", "read catalog.yaml from this local path instead of fetching it")
	url := fs.String("catalog-url", "", "fetch the catalog from this URL (default: the public Docker MCP catalog)")
	skopeo := fs.String("skopeo", "", "skopeo binary to resolve the index digest with (default: skopeo on PATH)")
	if code, ok := opParse(fs, args, stdout, stderr, catalogUsage); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "show takes exactly one argument: the catalog entry name\n\n")
		catalogUsage(stderr)
		return exitCannotRun
	}
	deps := catalogDeps{source: catalogSource(*file, *url), resolver: catalog.NewSkopeoResolver(*skopeo)}
	return runCatalogShow(deps, fs.Arg(0), stdout, stderr)
}

// runCatalogShow prints the entry, the qualified ref, the resolved index
// digest, the origin state, and what maps vs. what is refused -- read-only.
func runCatalogShow(deps catalogDeps, name string, stdout, stderr io.Writer) int {
	cat, ok := fetchCatalog(deps, stderr)
	if !ok {
		return exitCannotRun
	}
	entry, found := cat.Lookup(name)
	if !found {
		fmt.Fprintf(stderr, "no catalog entry named %q.\n\nList them with:\n\n    mcp-gateway catalog list\n", name)
		return exitProblem
	}

	fmt.Fprintf(stdout, "Catalog entry %q (type %s).\n\n", name, opDash(entry.Type))

	// The ref gate, shown to the operator first: a ref that fails here never
	// reaches the resolver or an entry.
	qualified, _, err := catalog.QualifyForImport(entry.Image)
	if err != nil {
		fmt.Fprintf(stdout, "This entry cannot be imported: %v\n", err)
		return exitProblem
	}

	resolved, err := deps.resolver.ResolveIndex(catalogContext(), qualified)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return exitCannotRun
	}

	built, err := catalog.BuildEntry(entry, qualified, resolved.IndexDigest)
	if err != nil {
		var ref *catalog.Refusal
		if errors.As(err, &ref) {
			fmt.Fprintf(stdout, "This entry cannot be imported: %v\n", err)
			return exitProblem
		}
		fmt.Fprintf(stderr, "%v\n", err)
		return exitCannotRun
	}

	if !printCatalogEntry(stdout, stderr, built, resolved, entry) {
		return exitProblem
	}
	fmt.Fprintf(stdout, "\nImport it with:\n\n    mcp-gateway catalog import %s -yes\n\nThen sign it -- the signature is what holds the entry:\n\n    mcp-gateway sign %s\n", name, name)
	return exitOK
}

// catalogImport imports one entry, writing it on -yes.
func catalogImport(args []string, stdout, stderr io.Writer) int {
	fs, configPath := opFlagSet("catalog import", stderr)
	file := fs.String("catalog-file", "", "read catalog.yaml from this local path instead of fetching it")
	url := fs.String("catalog-url", "", "fetch the catalog from this URL (default: the public Docker MCP catalog)")
	skopeo := fs.String("skopeo", "", "skopeo binary to resolve the index digest with (default: skopeo on PATH)")
	yes := fs.Bool("yes", false, "write the entry after printing it; without -yes nothing is written")
	if code, ok := opParse(fs, args, stdout, stderr, catalogUsage); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "import takes exactly one argument: the catalog entry name\n\n")
		catalogUsage(stderr)
		return exitCannotRun
	}
	name := fs.Arg(0)
	deps := catalogDeps{source: catalogSource(*file, *url), resolver: catalog.NewSkopeoResolver(*skopeo)}
	return opRun(*configPath, stdout, stderr, func(e *opEnv) int {
		return runCatalogImport(e, deps, name, *yes, stdout, stderr)
	})
}

// runCatalogImport builds the oci entry, prints it with its digest and origin
// state, and -- only on yes -- registers it through the same path a
// hand-written oci entry takes, leaving it unsigned.
func runCatalogImport(e *opEnv, deps catalogDeps, name string, yes bool, stdout, stderr io.Writer) int {
	cat, ok := fetchCatalog(deps, stderr)
	if !ok {
		return exitCannotRun
	}
	entry, found := cat.Lookup(name)
	if !found {
		fmt.Fprintf(stderr, "no catalog entry named %q.\n\nList them with:\n\n    %s\n", name, e.cmd("catalog list"))
		return exitProblem
	}

	qualified, _, err := catalog.QualifyForImport(entry.Image)
	if err != nil {
		fmt.Fprintf(stderr, "refusing to import %q: %v\n", name, err)
		return exitCannotRun
	}

	resolved, err := deps.resolver.ResolveIndex(catalogContext(), qualified)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return exitCannotRun
	}

	built, err := catalog.BuildEntry(entry, qualified, resolved.IndexDigest)
	if err != nil {
		var ref *catalog.Refusal
		if errors.As(err, &ref) {
			fmt.Fprintf(stderr, "refusing to import %q: %v\n", name, err)
			return exitProblem
		}
		fmt.Fprintf(stderr, "%v\n", err)
		return exitCannotRun
	}

	fmt.Fprintf(stdout, "Importing catalog entry %q as an oci upstream.\n\n", name)
	if !printCatalogEntry(stdout, stderr, built, resolved, entry) {
		return exitProblem
	}

	// The confirmation gate (ADR-0067 §4 point 3): nothing is written without
	// the operator confirming this exact digest. -yes is that confirmation,
	// with the eyes open -- the entry above is what gets written.
	if !yes {
		fmt.Fprintf(stdout, "\nNothing was written. Review the entry above, then re-run with -yes to\nregister it:\n\n    %s %s -yes\n", e.cmd("catalog import"), name)
		return exitOK
	}

	// The same pre-registration validation a hand-written entry passes
	// (upstream register): the registry's rules, then the dialer's.
	if err := validateEntry(built.Entry, nil); err != nil {
		var ir *ingestRefusal
		if errors.As(err, &ir) {
			fmt.Fprint(stderr, ir.msg)
		} else {
			fmt.Fprintf(stderr, "%v\n", err)
		}
		return exitCannotRun
	}

	fmt.Fprintf(stdout, "\n")
	// runUpstreamRegisterReport runs credentialedStdioRefusal + Register and
	// prints the unsigned / sign-NAME warning, so a catalog import ends in the
	// exact same state a hand-written oci entry does: registered, UNSIGNED,
	// tools pending (ADR-0067 §4 point 4, §6).
	return runUpstreamRegisterReport(e, built.Entry, nil)
}

// printCatalogEntry prints the exact oci entry an import would register, its
// resolved digest, network policy, env var NAMES, origin state and
// provenance commit, plus any literal-value env vars the operator must place
// in the vault. It is the operator's view before the confirmation gate
// (ADR-0067 §4 point 3). Returns false if the table could not be flushed.
func printCatalogEntry(stdout, stderr io.Writer, built catalog.BuildResult, resolved catalog.Resolved, src *catalog.Entry) bool {
	tw := opTable(stdout)
	fmt.Fprintf(tw, "  name\t%s\n", built.Entry.Name)
	fmt.Fprintf(tw, "  transport\t%s\n", built.Entry.Transport)
	fmt.Fprintf(tw, "  image\t%s\n", built.Entry.Image)
	fmt.Fprintf(tw, "  network\t%s\n", networkFromArgs(built.Entry.Args))
	fmt.Fprintf(tw, "  env var names\t%s\n", opDash(strings.Join(built.Entry.EnvVarNames, ", ")))
	fmt.Fprintf(tw, "  origin\t%s\n", originState(resolved))
	fmt.Fprintf(tw, "  provenance commit\t%s\n", opDash(provenanceCommit(resolved, src)))
	if !opFlushTable(tw, stderr) {
		return false
	}
	// The digest-pin is the load-bearing control against a rug-pull
	// (ADR-0067 §4 point 1); say so plainly, since the operator is confirming
	// this exact digest.
	fmt.Fprintf(stdout, "\nThe image is pinned to the resolved manifest-list (index) digest above; the\ncatalog's tag is not written. ENV VAR NAMES lists names only -- each secret is\nput in the vault by name, in a separate step.\n")
	if len(built.LiteralEnvNames) > 0 {
		fmt.Fprintf(stdout, "\nThe catalog gives a literal value for %s: %s. The oci model has no field for a\nvalue, so none is imported -- put each in the vault by name.\n",
			opPlural(len(built.LiteralEnvNames), "this variable", "these variables"),
			strings.Join(built.LiteralEnvNames, ", "))
	}
	if originState(resolved) == originNoSignature {
		fmt.Fprintf(stdout, "\nOrigin state is \"%s\": the image carries no verifiable origin signature (the\ncase for every mcp/ image today). This does not block the import -- it is held\nby the digest pin above and by your own signature once you run `sign`.\n", originNoSignature)
	}
	return true
}

const (
	originVerified    = "verified"
	originNoSignature = "no origin signature"
)

// originState renders the best-effort origin result (ADR-0067 §3): "verified"
// only when an origin signature was checked against an opt-in anchor over the
// index digest, else "no origin signature".
func originState(r catalog.Resolved) string {
	if r.Provenance.OriginVerified {
		return originVerified
	}
	return originNoSignature
}

// provenanceCommit is the upstream commit the digest corresponds to: the
// catalog's source.commit, matched against the image's revision label when
// the resolver read one. When both are present and differ, both are shown so
// the mismatch is visible rather than silently resolved.
func provenanceCommit(r catalog.Resolved, src *catalog.Entry) string {
	catalogCommit := strings.TrimSpace(src.Source.Commit)
	revision := strings.TrimSpace(r.Provenance.Revision)
	switch {
	case revision == "":
		return catalogCommit
	case catalogCommit == "" || catalogCommit == revision:
		return revision
	default:
		return fmt.Sprintf("%s (catalog) != %s (image label)", catalogCommit, revision)
	}
}

// networkFromArgs reads the --network policy out of an oci entry's Args, for
// display. The importer always writes exactly one such flag.
func networkFromArgs(args []string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--network="); ok {
			return v
		}
	}
	return "-"
}
