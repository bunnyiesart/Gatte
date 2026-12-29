// Operator Console -- the "upstream" subcommand: the Upstream Registry's
// operator surface.

package main

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/bunnyiesart/Gatte/internal/registry"
	"github.com/bunnyiesart/Gatte/internal/signer"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// cmdUpstream implements "mcp-gateway upstream": list, register and
// deregister backend MCP servers.
func cmdUpstream(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		upstreamUsage(stderr)
		return exitCannotRun
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return upstreamList(rest, stdout, stderr)
	case "register":
		return upstreamRegister(rest, stdout, stderr)
	case "deregister":
		return upstreamDeregister(rest, stdout, stderr)
	case "update":
		return upstreamUpdate(rest, stdout, stderr)
	case "maintenance":
		return upstreamMaintenance(rest, stdout, stderr)
	case "redial":
		return upstreamRedial(rest, stdout, stderr)
	case "-h", "--help", "help":
		upstreamUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown \"upstream\" subcommand %q\n\n", sub)
		upstreamUsage(stderr)
		return exitCannotRun
	}
}

func upstreamUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  mcp-gateway upstream list [-config FILE] [-json]
  mcp-gateway upstream register [-config FILE] -name NAME -transport stdio
                                -command CMD [-arg ARG ...]
                                [-env VARNAME ...]
  mcp-gateway upstream register [-config FILE] -name NAME -transport oci
                                -image NAME@sha256:HEX [-arg PODMAN-FLAG ...]
                                [-env VARNAME ...]
  mcp-gateway upstream register [-config FILE] -name NAME -transport http
                                -url BASE-URL -openapi FILE|URL
                                [-auth-kind bearer|header|query|none [-auth-name NAME]]
                                [-env VARNAME] [-allow-cidr CIDR ...]
  mcp-gateway upstream register [-config FILE] -name NAME -transport remote
                                -url MCP-ENDPOINT-URL
                                [-auth-kind bearer|header|none [-auth-name NAME]]
                                [-env VARNAME] [-remote-kind streamable]
                                [-allow-cidr CIDR ...]
  mcp-gateway upstream update [-config FILE] -image NAME@sha256:HEX NAME
  mcp-gateway upstream deregister [-config FILE] NAME
  mcp-gateway upstream maintenance on|off [-config FILE] NAME [-message TEXT] [-until T]
  mcp-gateway upstream maintenance list [-config FILE] [-json]
  mcp-gateway upstream redial [-config FILE] [-wait 2m] [-json] NAME

"upstream update" moves an oci entry to a new image digest in place and keeps
its tool approvals: each one holds only while the new image advertises the
byte-identical definition, and one that differs becomes changed at the next
discovery, as for any backend. The old signature no longer verifies the
entry, so the gateway refuses it until root signs it again ("sign NAME").
Deregistering instead would put every tool back in review (design/adr/0043).

"upstream maintenance" announces planned maintenance of one backend; see
"mcp-gateway maintenance -h". "upstream redial" drops the running gateway's
connection to one backend and dials it again with the vault as it is now;
see "mcp-gateway reload -h".

Registering does not sign. Run "mcp-gateway sign NAME" afterwards, or the
gateway will not trust the entry.

-env takes environment variable NAMES only, never values: the Credential
Vault resolves a name to a value in memory at spawn time, and the registry
has no field capable of holding a secret.

-transport oci runs the upstream as an ephemeral container (podman run --rm
-i), and -image must be pinned to an exact digest -- NAME@sha256: plus 64 hex
characters -- because the signature covers the image, and a tag can be
repointed at other bytes. Print the digest with:
    podman inspect --format '{{index .RepoDigests 0}}' NAME:TAG
For oci, -arg carries podman flags the entry signs (e.g. -arg --network=none).
--network takes none (the default), slirp4netns, pasta or a podman network
name; host, private, container:*, ns:* and ":options" are refused. Which
hosts a networked backend reaches is the host firewall's job; "upstream list
-json" states each entry's network for it (design/adr/0033).

-transport http registers a REST API the gateway itself calls: one tool per
operation of the OpenAPI 3.x document -openapi names (a file, or an http(s)
URL fetched once, now, with no credential and under the gateway's own egress
guard). The set is frozen and signed with the entry; the document is never
re-read. -url is the destination -- scheme, host, port and base path -- and
the only one: a host the document names is ignored, its base path is folded
in when -url has none. -auth-kind says where the ONE secret -env names is
injected on every call (bearer: Authorization; header/query: the location
-auth-name names); left out, it is derived when the document declares exactly
one apiKey or bearer scheme, and "none" refuses that and registers keyless.
POST, PUT, PATCH and DELETE tools are sensitive: approval alone does not make
one callable (design/adr/0047, 0048).

The REST egress guard refuses private and internal addresses by default, so a
backend on a private address -- a SIEM or case system reached over a VPN -- is
refused unless you opt it in. -allow-cidr names a private CIDR the guard may
reach for THIS backend only (repeat for more); only private ranges (RFC 1918,
100.64.0.0/10, fc00::/7) are accepted. The list is signed with the entry, so it
is reviewed, never a blanket disable of the guard (design/adr/0048).

-transport remote registers a native MCP server reached by URL over Streamable
HTTP: the gateway holds a live session and the server announces its own
tools, which start pending like any other backend's. -url is the endpoint,
signed whole; it is reached only through the gateway's egress guard, as for
http (no internal address, no redirect off its origin). -auth-kind bearer or
header sends the ONE secret -env names as the gateway's own token on every
request; the analyst's token is never forwarded. -remote-kind defaults to
streamable; sse is reserved and not yet built. -allow-cidr opts this remote
backend into a private CIDR the egress guard may reach -- the same signed,
reviewed, private-only allowlist as the http transport, for a native MCP
backend on a private address (a sibling container or a SIEM reached over a
VPN); without it a private endpoint is refused. The gateway cannot isolate a
remote backend, and what it connects to after a call is outside the
gateway's view (design/adr/0058).

Exit codes: 0 ok, 1 ran and found a problem, 2 could not run.
`)
}

// upstreamList prints every registered entry, with its signature state.
func upstreamList(args []string, stdout, stderr io.Writer) int {
	fs, configPath := opFlagSet("upstream list", stderr)
	asJSON := fs.Bool("json", false, "print JSON instead of an aligned table")
	if code, ok := opParse(fs, args, stdout, stderr, upstreamUsage); !ok {
		return code
	}
	if !opNoArgs(fs, stderr, upstreamUsage) {
		return exitCannotRun
	}
	return opRun(*configPath, stdout, stderr, func(e *opEnv) int {
		return runUpstreamList(e, *asJSON)
	})
}

// upstreamJSON is the -json shape of one registry entry. It carries env
// var names, like the table does, and nothing else that could ever be a
// secret -- there is no such field to carry.
type upstreamJSON struct {
	Name      string   `json:"name"`
	Transport string   `json:"transport"`
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
	URL       string   `json:"url,omitempty"`
	Image     string   `json:"image,omitempty"`
	// RemoteKind is set for a remote entry only.
	RemoteKind string `json:"remote_kind,omitempty"`
	// Network is the namespace the backend runs in (design/adr/0033):
	// "host" for stdio, the resolved --network for oci ("none" when the
	// entry declares none), or "" with NetworkError set when the oci
	// adapter would refuse the entry's Args.
	Network      string    `json:"network"`
	NetworkError string    `json:"network_error,omitempty"`
	EnvVarNames  []string  `json:"env_var_names"`
	Signature    string    `json:"signature"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func runUpstreamList(e *opEnv, asJSON bool) int {
	entries, err := e.upstreams().List(e.ctx())
	if err != nil {
		fmt.Fprintf(e.stderr, "registry: %v\n", err)
		return exitCannotRun
	}

	// Signature state is resolved once, here, and reused by both output
	// formats so the table and the JSON can never disagree about whether
	// the gateway will trust an entry.
	states := make([]signatureState, len(entries))
	for i, entry := range entries {
		state, err := entrySignatureState(e, entry)
		if err != nil {
			fmt.Fprintf(e.stderr, "signatures: %v\n", err)
			return exitCannotRun
		}
		states[i] = state
	}

	if asJSON {
		out := make([]upstreamJSON, 0, len(entries))
		for i, entry := range entries {
			out = append(out, upstreamRow(entry, states[i]))
		}
		if err := opJSON(e.stdout, out); err != nil {
			fmt.Fprintf(e.stderr, "writing json: %v\n", err)
			return exitCannotRun
		}
		if len(entries) == 0 {
			return exitProblem
		}
		return exitOK
	}

	if len(entries) == 0 {
		fmt.Fprintf(e.stdout, "No upstream servers are registered.\n\nRegister one with:\n\n    %s -name NAME -transport stdio -command CMD\n", e.cmd("upstream register"))
		return exitProblem
	}

	tw := opTable(e.stdout)
	fmt.Fprintln(tw, "NAME\tTRANSPORT\tCOMMAND / URL\tENV VAR NAMES\tSIGNED")
	for i, entry := range entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			entry.Name,
			entry.Transport,
			opCommandLine(entry),
			opDash(strings.Join(entry.EnvVarNames, ", ")),
			states[i],
		)
	}
	if !opFlushTable(tw, e.stderr) {
		return exitProblem
	}

	var unsigned, invalid []string
	for i, entry := range entries {
		switch states[i] {
		case sigUnsigned:
			unsigned = append(unsigned, entry.Name)
		case sigInvalid:
			invalid = append(invalid, entry.Name)
		}
	}

	fmt.Fprintf(e.stdout, "\n%d %s. ENV VAR NAMES lists names only; the values live in the\nCredential Vault and are never stored here or printed.\n",
		len(entries), opPlural(len(entries), "entry", "entries"))

	if len(unsigned) > 0 {
		verb := "warns about"
		if e.cfg.Signer.SignaturesRequired() {
			verb = "refuses to serve"
		}
		fmt.Fprintf(e.stdout, "\n%d unsigned %s: %s\nThe gateway %s an unsigned entry (signer.require_signed = %t). Sign with:\n\n    %s NAME\n",
			len(unsigned), opPlural(len(unsigned), "entry", "entries"),
			strings.Join(unsigned, ", "), verb, e.cfg.Signer.SignaturesRequired(), e.cmd("sign"))
	}
	if len(invalid) > 0 {
		// An absent signature is the normal state of a new entry; a
		// signature the gateway will not accept is positive evidence that
		// something is wrong (ADR-0006 item 4). The two must not read alike
		// in a table an operator skims.
		//
		// Since ADR-0010 there are two ways to land here, and they call for
		// completely different actions, so the message names both rather
		// than asserting the one it cannot distinguish from the outside.
		// Blaming "the entry changed" when the real cause is a key missing
		// from trusted_keys sends the operator hunting for a tampering that
		// did not happen -- and, worse, teaches them that this warning is
		// usually noise.
		fmt.Fprintf(e.stdout, "\nWARNING: the gateway will NOT serve %d %s a stored signature it does\nnot accept: %s\nEither the entry changed after it was signed, or it was signed by a key that\nis not in signer.trusted_keys. Neither has a benign reading on its own:\nfind out which it is -- and what changed, or whose key that is -- before\nre-signing.\n",
			len(invalid), opPlural(len(invalid), "entry with", "entries with"),
			strings.Join(invalid, ", "))
	}
	return exitOK
}

// upstreamRow is the -json and API shape of one entry: names only, never a
// value.
func upstreamRow(entry registry.UpstreamServer, state signatureState) upstreamJSON {
	row := upstreamJSON{
		Name:        entry.Name,
		Transport:   string(entry.Transport),
		Command:     entry.Command,
		Args:        entry.Args,
		URL:         entry.URL,
		Image:       entry.Image,
		RemoteKind:  string(entry.RemoteKind),
		EnvVarNames: envVarNamesOrEmpty(entry),
		Signature:   string(state),
		CreatedAt:   entry.CreatedAt,
		UpdatedAt:   entry.UpdatedAt,
	}
	if network, err := entryNetwork(entry); err != nil {
		row.NetworkError = err.Error()
	} else {
		row.Network = network
	}
	return row
}

// opUpstreams is the registry as the management API returns it, with each
// entry's signature state resolved the way `upstream list` resolves it.
func opUpstreams(e *opEnv) ([]adminapi.Upstream, error) {
	entries, err := e.upstreams().List(e.ctx())
	if err != nil {
		return nil, err
	}
	out := make([]adminapi.Upstream, 0, len(entries))
	for _, entry := range entries {
		state, err := entrySignatureState(e, entry)
		if err != nil {
			return nil, err
		}
		out = append(out, apiUpstream(upstreamRow(entry, state)))
	}
	return out, nil
}

// envVarNamesOrEmpty keeps the JSON field an array rather than null, so a
// consumer never has to distinguish "no names" from "field missing".
func envVarNamesOrEmpty(s registry.UpstreamServer) []string {
	if s.EnvVarNames == nil {
		return []string{}
	}
	return s.EnvVarNames
}

// upstreamRegister adds an entry to the registry.
func upstreamRegister(args []string, stdout, stderr io.Writer) int {
	fs, configPath := opFlagSet("upstream register", stderr)
	name := fs.String("name", "", "name of the entry, e.g. \"casemgmt\" (required)")
	transport := fs.String("transport", string(registry.TransportStdio), "\"stdio\" (spawn a process), \"oci\" (an ephemeral podman container), \"http\" (a REST API the gateway itself calls, one tool per operation of the OpenAPI document -openapi names) or \"remote\" (a native MCP server reached by URL)")
	command := fs.String("command", "", "command to spawn, for -transport stdio")
	image := fs.String("image", "", "digest-pinned image to run, for -transport oci: NAME@sha256:<64 hex>")
	url := fs.String("url", "", "base URL of the API, for -transport http: scheme, host, port and base path, as signed and as the only destination the gateway dials for this entry; no userinfo, query or fragment. A base path the document declares is folded in when this has none. For -transport remote: the MCP endpoint, signed whole")
	openapi := fs.String("openapi", "", "for -transport http (required): the OpenAPI 3.0.x/3.1.x document, JSON or YAML, as a FILE path or an http(s) URL. A URL is fetched once, now, with no credential and under the same egress guard as the gateway's calls, including this entry's -allow-cidr allowlist (so a private address is reached only when allowlisted; no loopback, no redirect off its origin, no userinfo or query); a document that needs a credential to read is downloaded by you and passed as a file")
	authKind := fs.String("auth-kind", "", "for -transport http: where the one secret -env names is injected on every call: \"bearer\" (Authorization: Bearer), \"header\" (the header -auth-name names), \"query\" (the query parameter -auth-name names) or \"none\" (keyless). Left out: keyless, unless the document declares exactly one apiKey or http bearer scheme, which is then derived and printed")
	authName := fs.String("auth-name", "", "for -auth-kind header or query: the header or query parameter name the secret is injected as; a parameter of the document on the same name is refused (the server-side value wins)")
	remoteKind := fs.String("remote-kind", "", "for -transport remote: the MCP client transport, \"streamable\" (the default); \"sse\" is reserved and not yet built")
	var allowCIDRs opStringList
	fs.Var(&allowCIDRs, "allow-cidr", "for -transport http or remote: a private CIDR this backend's egress guard may reach (e.g. 10.0.0.0/8); repeat for more. The guard otherwise refuses every private, loopback and link-local address. Only private ranges (RFC 1918, 100.64.0.0/10, fc00::/7) are accepted, and the list is signed with the entry -- a reviewed opt-in for one backend, never a blanket disable")
	var argv opStringList
	fs.Var(&argv, "arg", "argument for the spawned command; repeat, in order")
	var envs opStringList
	fs.Var(&envs, "env", "NAME of an environment variable the upstream needs; repeat. Names only, never values. For -transport http: exactly one, the secret -auth-kind injects, and none for a keyless entry")
	if code, ok := opParse(fs, args, stdout, stderr, upstreamUsage); !ok {
		return code
	}
	if !opNoArgs(fs, stderr, upstreamUsage) {
		return exitCannotRun
	}

	// Checked before registry.Validate so the message can be specific,
	// and -- the reason this exists at all -- so the offending argument is
	// never echoed. If an operator pasted TOKEN=hunter2 here, repeating it
	// in an error message would put the secret in their scrollback, their
	// shell history's neighbourhood, and any terminal recording. Only the
	// part left of "=" is printed.
	for _, raw := range envs {
		if before, _, found := strings.Cut(raw, "="); found {
			fmt.Fprintf(stderr, "-env %q looks like NAME=value (the value is not echoed here).\n\n-env takes the NAME of an environment variable only. The registry never\nstores a secret value: the Credential Vault resolves the name to a value in\nmemory at spawn time (design/adr/0003-security-controls.md).\n", before)
			return exitCannotRun
		}
	}

	entry := registry.UpstreamServer{
		Name:        *name,
		Transport:   registry.Transport(*transport),
		Command:     *command,
		Args:        argv,
		URL:         *url,
		Image:       *image,
		EnvVarNames: envs,
	}
	// The per-backend egress allowlist is a signed field the http and remote
	// egress guard reads: refuse it by name on any other transport, and
	// normalise it to the stored form before it reaches the URL and dial-time
	// checks (which read it).
	if len(allowCIDRs) > 0 {
		if entry.Transport != registry.TransportHTTP && entry.Transport != registry.TransportRemote {
			fmt.Fprintf(stderr, "-allow-cidr applies to -transport http and remote only; it is the egress guard's per-backend allowlist of private CIDRs.\n\n")
			upstreamUsage(stderr)
			return exitCannotRun
		}
		normalized, err := normalizeAllowCIDRs(allowCIDRs)
		if err != nil {
			fmt.Fprintf(stderr, "-allow-cidr: %v\n\n", err)
			upstreamUsage(stderr)
			return exitCannotRun
		}
		entry.EgressAllowCIDRs = normalized
	}
	// An http entry's URL, auth descriptor and operation set come from the
	// -openapi document, read and translated before the database is opened
	// like every other refusal here (ADR-0047 §3). The three http-only
	// flags are refused by name on any other transport.
	var report *httpIngestReport
	if msg := remoteFlags(&entry, *openapi, *authKind, *authName, *remoteKind); msg != "" {
		fmt.Fprintf(stderr, "%s\n\n", msg)
		upstreamUsage(stderr)
		return exitCannotRun
	}
	switch entry.Transport {
	case registry.TransportHTTP:
		r, code := ingestForRegister(&entry, *openapi, *authKind, *authName, stdout, stderr)
		if code != exitOK {
			return code
		}
		report = r
	case registry.TransportRemote:
		// Flags applied by remoteFlags above; validateEntry checks them.
	default:
		if msg := httpFlagsRefusal(entry.Transport, *openapi, *authKind, *authName); msg != "" {
			fmt.Fprintf(stderr, "%s\n\n", msg)
			upstreamUsage(stderr)
			return exitCannotRun
		}
	}
	// The registry's rules and the dialer's, for every transport
	// (validateEntry, shared with the management API's register).
	if err := validateEntry(entry, report); err != nil {
		var ir *ingestRefusal
		if errors.As(err, &ir) {
			fmt.Fprint(stderr, ir.msg)
		}
		upstreamUsage(stderr)
		return exitCannotRun
	}

	return opRun(*configPath, stdout, stderr, func(e *opEnv) int {
		return runUpstreamRegisterReport(e, entry, report)
	})
}

// nameNote renders " name X" for a descriptor that has a name, or "".
func nameNote(authName string) string {
	if authName == "" {
		return ""
	}
	return " name " + strconv.Quote(authName)
}

// runUpstreamRegister registers entry and reports on it; the http report,
// when there is one, is printed by runUpstreamRegisterReport.
func runUpstreamRegister(e *opEnv, entry registry.UpstreamServer) int {
	return runUpstreamRegisterReport(e, entry, nil)
}

// runUpstreamRegisterReport is runUpstreamRegister plus, for an http entry,
// the ingestion report printed right after the entry's own table -- after
// the registry accepted the entry, so the tools it lists exist, and before
// the signature-state block, whose warnings are the louder thing and should
// be the last thing read.
func runUpstreamRegisterReport(e *opEnv, entry registry.UpstreamServer, report *httpIngestReport) int {
	// Needs the configuration, so it is here and not beside
	// dialTimeRefusal in cmdUpstream (design/adr/0034 item 4).
	if err := credentialedStdioRefusal(entry, e.cfg); err != nil {
		fmt.Fprintf(e.stderr, "refusing to register %q: %v\n", entry.Name, err)
		return exitCannotRun
	}
	err := e.upstreams().Register(e.ctx(), entry)
	switch {
	case errors.Is(err, registry.ErrAlreadyExists):
		fmt.Fprintf(e.stderr, "an upstream named %q is already registered.\n\nDeregister it first, or choose another name:\n\n    %s %s\n", entry.Name, e.cmd("upstream deregister"), entry.Name)
		return exitProblem
	case errors.Is(err, registry.ErrInvalid):
		fmt.Fprintf(e.stderr, "%v\n", err)
		return exitCannotRun
	case err != nil:
		fmt.Fprintf(e.stderr, "registry: %v\n", err)
		return exitCannotRun
	}

	fmt.Fprintf(e.stdout, "Registered %q.\n\n", entry.Name)
	tw := opTable(e.stdout)
	fmt.Fprintf(tw, "  transport\t%s\n", entry.Transport)
	fmt.Fprintf(tw, "  command / url\t%s\n", opCommandLine(entry))
	if entry.Image != "" {
		fmt.Fprintf(tw, "  image\t%s\n", entry.Image)
	}
	fmt.Fprintf(tw, "  env var names\t%s\n", opDash(strings.Join(entry.EnvVarNames, ", ")))
	if entry.Transport == registry.TransportHTTP {
		// The injection location is a signed field (canonical/v3-http) and
		// the thing an operator most needs to check against the API's
		// documentation, so it is in the table, not only in the report.
		fmt.Fprintf(tw, "  auth\t%s\n", opAuthLine(entry))
		fmt.Fprintf(tw, "  operations\t%s\n", opOperationsLine(entry))
		if len(entry.EgressAllowCIDRs) > 0 {
			// A signed field that widens the egress guard, so it is in the
			// table the operator checks before signing, not only in the report.
			fmt.Fprintf(tw, "  egress allowlist\t%s\n", strings.Join(entry.EgressAllowCIDRs, ", "))
		}
	}
	if entry.Transport == registry.TransportRemote {
		fmt.Fprintf(tw, "  auth\t%s\n", opRemoteAuthLine(entry))
		fmt.Fprintf(tw, "  remote kind\t%s\n", entry.RemoteKind)
		if len(entry.EgressAllowCIDRs) > 0 {
			// A signed field that widens the egress guard, so it is in the
			// table the operator checks before signing (as for an http entry).
			fmt.Fprintf(tw, "  egress allowlist\t%s\n", strings.Join(entry.EgressAllowCIDRs, ", "))
		}
	}
	if !opFlushTable(tw, e.stderr) {
		return exitProblem
	}
	// Reaching here with a credentialed stdio entry means the opt-in is on.
	// That is a supported deployment (hosts without podman), so this is a
	// pointer, not a refusal, and it leaves the exit status alone.
	if entry.Transport == registry.TransportStdio && len(entry.EnvVarNames) > 0 {
		fmt.Fprint(e.stdout, "\nNote: this stdio entry runs as the gateway's own user and can read the whole vault; -transport oci -image NAME@sha256:... is the isolated path (design/adr/0034).\n")
	}
	if report != nil && !printIngestReport(e.stdout, report, entry.Name, e.cmd) {
		return exitProblem
	}

	// Registering deliberately does not sign: signing needs the private
	// key, and an operator should know exactly when that key is used. But
	// an entry the gateway will refuse (or warn about) is a confusing
	// thing to have created silently, so say it here rather than let it be
	// discovered from a log line one reconciliation interval later
	// (ADR-0020; before it, the answer was "at the next restart").
	//
	// What this used to do was print "NOT SIGNED" categorically, without
	// ever opening the signature store -- an assertion about a table it
	// never read. Signatures are keyed by *name*, not by entry, so a name
	// that has been used before can still carry one: deregister removes it,
	// but a hand-edited database, a restore from backup, or a crash between
	// deregister's two deletes does not. In that state the console said
	// "NOT SIGNED ... will NOT be served" and `upstream list`, one command
	// later, said SIGNED: yes. Both cannot be true, and the one that was
	// wrong is the one an operator reads at the moment they decide whether
	// there is anything left to do (GAB-25).
	//
	// entrySignatureState is the same function `upstream list` uses, and
	// therefore the same answer the gateway will reach at boot.
	state, err := entrySignatureState(e, entry)
	if err != nil {
		// The entry is registered; only the reading of the signature store
		// failed. Saying nothing about signing would be the same silence
		// this block exists to break, and guessing would be worse than the
		// bug being fixed here.
		fmt.Fprintf(e.stderr, "\nWARNING: %q was registered, but whether it is signed could not be determined: %v\nDo not assume either way -- find out before relying on this entry:\n\n    %s\n", entry.Name, err, e.cmd("upstream list"))
		return exitProblem
	}

	switch state {
	case sigValid:
		// The loud case, and the reason this is exitProblem rather than a
		// footnote. A signature that verifies an entry created seconds ago
		// was not made by anybody reviewing *this* entry -- it was made
		// for a previous occupant of the name, and it matches because the
		// new entry runs the same command with the same arguments and the
		// same env var names. That is exactly the transplant including
		// Name in the canonical form (ADR-0006 item 3) exists to prevent,
		// handed over for free by the name being reused.
		//
		// It is not automatically an attack -- re-registering an entry you
		// just removed by mistake lands here too -- but it means the
		// gateway will serve this entry, immediately, on the strength of a
		// review nobody performed today. "Immediately" got shorter with
		// ADR-0020: a running gateway picks this up at its next
		// reconciliation instead of at the next restart, so the window in
		// which somebody might notice and deregister is now minutes.
		fmt.Fprintf(e.stdout, `
WARNING: this entry is ALREADY SIGNED, and nobody signed it just now.

A signature is stored under the name %q and it VERIFIES the entry that was
just created -- so a running gateway will bring it up within one reconciliation
interval, with no further action. Its tools still face the quarantine before
an analyst sees them; what nobody reviewed here is the ENTRY. Registering did not do that: the signature was already
there, left by a previous entry of the same name, and it matches because
this entry runs the same command with the same arguments and env var names.

That means what the gateway will trust here was vetted by whoever signed
that earlier entry, and nobody reviewed the one you just registered. If
that is not what you intended, remove it -- deregistering also removes the
stored signature:

    %s %s

If it is what you intended, sign it yourself so the signature belongs to
this entry and to you:

    %s %s

Either way, check what is actually stored:

    %s
`, entry.Name, e.cmd("upstream deregister"), entry.Name, e.cmd("sign"), entry.Name, e.cmd("upstream list"))
		return exitProblem

	case sigInvalid:
		// A stored signature that does not verify is refused no matter
		// what require_signed says (ADR-0006 item 4), so the require_signed
		// sentence below would be misleading here: this entry is not
		// servable either way.
		fmt.Fprintf(e.stdout, "\nWARNING: a signature is already stored under the name %q and it is INVALID for\nthe entry just registered -- it does not verify it, or it was made by a key\nthat is not in signer.trusted_keys.\n\nThe gateway refuses an entry with a signature it does not accept regardless of\nsigner.require_signed, so this entry will NOT be served. Left over from an\nearlier entry of this name, most likely. Signing replaces it:\n\n    %s %s\n",
			entry.Name, e.cmd("sign"), entry.Name)
		return exitProblem
	}

	verb := "warn about"
	consequence := "signer.require_signed is false today, so the entry will still be served"
	if e.cfg.Signer.SignaturesRequired() {
		verb = "refuse to serve"
		consequence = "signer.require_signed is true, so the entry will NOT be served until it is signed"
	}
	fmt.Fprintf(e.stdout, "\nThis entry is NOT SIGNED. Registering never signs -- signing is a separate,\ndeliberate use of the signing key. The gateway will %s an unsigned entry:\n%s.\n\nSign it now:\n\n    %s %s\n",
		verb, consequence, e.cmd("sign"), entry.Name)
	return exitOK
}

// upstreamDeregister removes an entry from the registry.
func upstreamDeregister(args []string, stdout, stderr io.Writer) int {
	fs, configPath := opFlagSet("upstream deregister", stderr)
	if code, ok := opParse(fs, args, stdout, stderr, upstreamUsage); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "deregister takes exactly one argument: the name of the entry to remove\n\n")
		upstreamUsage(stderr)
		return exitCannotRun
	}
	name := fs.Arg(0)

	return opRun(*configPath, stdout, stderr, func(e *opEnv) int {
		return runUpstreamDeregister(e, name)
	})
}

// Stages of deregisterEntry, in order; a failed stage stops the ones
// after it.
const (
	deregRegistry   = "registry"
	deregSignature  = "signature"
	deregQuarantine = "quarantine"
	deregHealth     = "health"
	deregResources  = "resources"
)

// deregisterOutcome is what deregisterEntry removed, and the stage that
// failed, if one did.
type deregisterOutcome struct {
	registered       bool
	signatureRemoved bool
	forgotten        int
	failed           string
	err              error
}

// deregisterEntry removes the registry row, then the stored signature,
// then the quarantine state, then the maintenance and health state, all
// keyed by name -- the CLI's `upstream deregister` and the management
// API's DELETE /v1/upstreams/{name} both go through it (design/adr/0050
// §2), so the order and the "a missing row does not stop the rest" rule
// below exist once.
//
// The signature is keyed by entry name and would outlive the entry.
// Left behind, it would authenticate a *future* entry registered under
// the same name with the same command -- exactly the transplant that
// including Name in the canonical form (ADR-0006 item 3) exists to
// prevent, handed over for free by a name being reused. Removing it is
// part of deregistering, not a separate chore to remember.
//
// Same argument as the signature, one component over (ADR-0013 item 2):
// quarantine state is keyed by upstream *name*, so an approval left
// behind here does not merely go stale -- it vouches for whatever is
// registered under that name next. This was reproduced on the live
// deployment: an upstream removed and re-registered with a different
// command, different credentials and a new signature had all three of
// its tools still approved and servable the moment it came up, because
// the quarantine never saw a new upstream at all. The fingerprint cannot
// cover this: a replacement advertising byte-identical definitions hashes
// to the approved baseline, because it *is* the approved baseline.
//
// The maintenance, health and last live listing (design/adr/0041) are
// keyed by name too. None of them vouches for anything, but a name
// registered again would come up "in maintenance" with another backend's
// message, or listed with another backend's tools while it is down.
func deregisterEntry(e *opEnv, name string) deregisterOutcome {
	var out deregisterOutcome
	switch err := e.upstreams().Deregister(e.ctx(), name); {
	case errors.Is(err, registry.ErrNotFound):
	case err != nil:
		out.failed, out.err = deregRegistry, err
		return out
	default:
		out.registered = true
	}
	switch err := e.signatures().Delete(e.ctx(), name); {
	case errors.Is(err, signer.ErrNotFound):
	case err != nil:
		out.failed, out.err = deregSignature, err
		return out
	default:
		out.signatureRemoved = true
	}
	n, err := e.tools().Forget(e.ctx(), name)
	if err != nil {
		out.failed, out.err = deregQuarantine, err
		return out
	}
	out.forgotten = n
	if err := e.health().Forget(e.ctx(), name); err != nil {
		out.failed, out.err = deregHealth, err
		return out
	}
	// The resource last-sample row self-clears each round (WriteUsage replaces
	// the set), but the short history is append-only, so a deregistered backend
	// would leave an orphan series behind. Forget drops both (design/adr/0073
	// §5). Keyed by name like the rest, so it belongs to deregistering.
	if err := e.resources().Forget(e.ctx(), name); err != nil {
		out.failed, out.err = deregResources, err
	}
	return out
}

// runUpstreamDeregister removes everything this gateway holds under one
// upstream name: the registry row, the stored signature, and the quarantine
// state. All three are keyed by name, which is why all three are this
// command's job.
//
// A missing registry row does not stop the other two, and that is GAB-25(b).
// This used to return on registry.ErrNotFound before reaching either
// cleanup -- so in exactly the state the warnings below describe (row gone,
// signature and approvals still there, both keyed by a name anyone may
// register next), the remedy those warnings prescribe did nothing and said
// "no such upstream". Getting that answer while stale approvals sit in the
// database is the worst of both: nothing was cleaned, and the operator was
// told there was nothing to clean.
func runUpstreamDeregister(e *opEnv, name string) int {
	out := deregisterEntry(e, name)
	if out.failed == deregRegistry {
		fmt.Fprintf(e.stderr, "registry: %v\n", out.err)
		return exitCannotRun
	}
	registryHadIt := out.registered

	if registryHadIt {
		fmt.Fprintf(e.stdout, "Deregistered %q.\n", name)
	} else {
		// Said first, and on stderr, because it is what the operator asked
		// about and is probably a typo. The command keeps going anyway:
		// whether a row exists says nothing about whether the state keyed
		// by the same name does.
		fmt.Fprintf(e.stderr, "no upstream named %q is registered.\n\nList what is:\n\n    %s\n", name, e.cmd("upstream list"))
		fmt.Fprintf(e.stdout, "\nChecking anyway for state left behind under that name -- a signature and\nany approvals are keyed by name, not by the entry, so they can outlive it.\n")
	}

	cleaned := 0
	switch {
	case out.failed == deregSignature:
		fmt.Fprintf(e.stderr, "\nWARNING: the stored signature under %q was NOT removed: %v\nA signature left behind would authenticate a future entry registered under\nthe same name. Remove it before reusing %q.\n", name, out.err, name)
		return exitProblem
	case !out.signatureRemoved:
		fmt.Fprintf(e.stdout, "There was no stored signature under this name.\n")
	default:
		cleaned++
		fmt.Fprintf(e.stdout, "Its stored signature was removed too, so the name cannot be reused by an\nentry nobody signed.\n")
	}

	switch {
	case out.failed == deregQuarantine:
		fmt.Fprintf(e.stderr, "\nWARNING: the quarantine state under %q was NOT removed: %v\nApprovals left behind are keyed by name, so anything registered under %q\nnext would be served under the approvals a human gave to the entry this\nstate belonged to. Clear them before reusing the name.\n", name, out.err, name)
		return exitProblem
	case out.forgotten == 0:
		fmt.Fprintf(e.stdout, "There were no observed tools under this name, so there was no quarantine\nstate to remove.\n")
	default:
		cleaned += out.forgotten
		fmt.Fprintf(e.stdout, "%d quarantine %s removed with it, so a future upstream registered under\nthis name starts from pending and has to be approved on its own -- an\nidentical-looking replacement does not inherit the review this one had.\n",
			out.forgotten, opPlural(out.forgotten, "entry was", "entries were"))
	}

	if out.failed == deregHealth {
		fmt.Fprintf(e.stderr, "\nWARNING: the maintenance and health state under %q was NOT removed: %v\nClear it before reusing %q: a backend registered under the name would inherit it.\n", name, out.err, name)
		return exitProblem
	}

	if out.failed == deregResources {
		fmt.Fprintf(e.stderr, "\nWARNING: the resource history under %q was NOT removed: %v\nClear it before reusing %q: a backend registered under the name would inherit\nits old resource samples.\n", name, out.err, name)
		return exitProblem
	}

	if registryHadIt {
		return exitOK
	}
	// exitProblem either way: a name with no registry row is either a typo
	// or a database that was still vouching for an entry nobody can see.
	// Both are things the operator asked about and did not get.
	if cleaned > 0 {
		fmt.Fprintf(e.stdout, "\nNothing was registered under %q, but state keyed by that name was, and it\nhas now been removed. Until this ran, the next entry registered under %q\nwould have inherited it.\n", name, name)
	} else {
		// Worth one line rather than silence: "no such upstream" on its own
		// leaves open whether anything is still stored under the name, and
		// that question is the whole reason this command keeps going.
		fmt.Fprintf(e.stdout, "\nSo nothing was left over either: the name %q is clean and safe to reuse.\n", name)
	}
	return exitProblem
}
