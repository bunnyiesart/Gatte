// Operator Console -- the "hold" subcommand: the per-call hold-and-approve
// queue (design/adr/0066). A sensitive, opted-in tool call is parked between
// the gateway's `allowed` record and the forward until an operator decides.
//
// `hold list` reads the durable mirror directly, with no running process:
// the queue is operational state an operator may read offline, like `access
// list`. `hold approve ID` and `hold deny ID` reach the LIVE registry, where
// a goroutine is blocked on the call, so they travel the serve-control path
// of ADR-0044 -- a row `serve` takes on SIGHUP -- rather than a database row
// the process never reads. That is also how "serve is not running" and "that
// hold is no longer pending" come back cleanly, through the shared path.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/internal/gateway"
	holdssqlite "github.com/bunnyiesart/Gatte/internal/holds/sqlite"
	"github.com/bunnyiesart/Gatte/internal/intercept"
	"github.com/bunnyiesart/Gatte/internal/visible"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

func cmdHold(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		holdUsage(stderr)
		return exitCannotRun
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return holdList(rest, stdout, stderr)
	case "approve", "deny":
		return holdDecision(sub, rest, stdout, stderr)
	case "show":
		return holdShow(rest, stdout, stderr)
	case "forward", "drop":
		return holdForwardDrop(sub, rest, stdin, stdout, stderr)
	case "-h", "--help", "help":
		holdUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown \"hold\" subcommand %q\n\n", sub)
		holdUsage(stderr)
		return exitCannotRun
	}
}

func holdUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  mcp-gateway hold list    [-config FILE] [-json]
  mcp-gateway hold approve [-config FILE] [-wait 2m] [-json] ID
  mcp-gateway hold deny    [-config FILE] [-wait 2m] [-json] ID
  mcp-gateway hold show    [-config FILE] [-json] [ID]
  mcp-gateway hold forward [-config FILE] [-args FILE] ID
  mcp-gateway hold drop    [-config FILE] ID

A sensitive tool call the operator opted in to holding (design/adr/0066) is
parked between the gateway's allowed record and the forward, until it is
approved, denied, or its deadline passes. The wait is fail-closed: only an
approval forwards; a denial, a timeout and a caller that hangs up all refuse.

list reads the queue from the database, with no running gateway: the held
calls awaiting a decision, each with the analyst, the tool and the deadline.
The full id is in -json and is what every other subcommand names.

approve and deny reach the RUNNING gateway, through a row it takes on SIGHUP
(like reload and redial): the decision is delivered to the goroutine blocked
on the call, which no database row could do. serve writes the operator-
attributed (acts-tool) hold-decision audit row, so the decision is on the
trail. A hold that is no longer pending -- already decided, expired, or lost
to a restart -- is reported "not pending"; nothing changed.

show, forward and drop are the interceptor (design/adr/0070): they reach the
running gateway over its loopback channel ([hold] intercept_socket), the only
path that carries the call's arguments. show prints a parked call's full
arguments; forward sends it on, unchanged or with the edited arguments read
from -args FILE (- for standard input); drop refuses it. forward and drop are
answered at once, not over SIGHUP, so they take no -wait. Only the arguments
may be edited; the tool, the caller and the backend are fixed.

-wait is how long to wait for serve's answer; serve takes the decision later
if it is busy, and "pending" is printed.

Exit codes: 0 ok, 1 ran and found a problem (a decision refused or still
pending), 2 could not run (serve is not running on this database, the
interceptor channel is off or unreachable, or the file does not load here).
`)
}

// holdInterceptClient builds the loopback-channel client, or fails when no
// [hold] intercept_socket is configured. The plaintext arguments travel only
// over this socket (design/adr/0070).
func holdInterceptClient(e *opEnv) (*intercept.Client, bool) {
	path := e.cfg.Hold.InterceptSocket
	if path == "" {
		fmt.Fprintln(e.stderr, "the interceptor channel is off: set [hold] intercept_socket to inspect, forward or drop a held call's arguments.")
		return nil, false
	}
	return intercept.NewClient(path), true
}

// interceptJSON is the -json shape of one active intercept, with the full
// plaintext arguments.
type interceptJSON struct {
	ID       string          `json:"id"`
	Subject  string          `json:"subject"`
	Tool     string          `json:"tool"`
	Upstream string          `json:"upstream"`
	Args     json.RawMessage `json:"args"`
	Created  time.Time       `json:"created"`
	Deadline time.Time       `json:"deadline"`
}

func holdShow(args []string, stdout, stderr io.Writer) int {
	fs, configPath := opFlagSet("hold show", stderr)
	asJSON := fs.Bool("json", false, "print JSON instead of a readable block")
	positional, code, ok := parseInterspersedWith(fs, args, stdout, stderr, holdUsage)
	if !ok {
		return code
	}
	if len(positional) > 1 {
		fmt.Fprint(stderr, "hold show takes at most one argument: the hold id\n")
		return exitCannotRun
	}
	return opRun(*configPath, stdout, stderr, func(e *opEnv) int {
		client, ok := holdInterceptClient(e)
		if !ok {
			return exitCannotRun
		}
		list, err := client.List(e.ctx())
		if err != nil {
			fmt.Fprintf(e.stderr, "hold show: %s\n", cliInterceptErr(err))
			return exitCannotRun
		}
		if len(positional) == 1 {
			id := positional[0]
			for _, it := range list {
				if it.ID == id {
					list = []intercept.Intercept{it}
					break
				}
			}
			if len(list) != 1 || list[0].ID != id {
				fmt.Fprintf(e.stderr, "no active intercept with id %q; it was decided, expired, or the gateway restarted.\n", id)
				return exitProblem
			}
		}
		if *asJSON {
			out := make([]interceptJSON, 0, len(list))
			for _, it := range list {
				out = append(out, interceptJSON{ID: it.ID, Subject: it.Subject, Tool: it.Tool, Upstream: it.Upstream,
					Args: it.Args, Created: it.Created, Deadline: it.Deadline})
			}
			if err := opJSON(e.stdout, out); err != nil {
				fmt.Fprintf(e.stderr, "writing json: %v\n", err)
				return exitCannotRun
			}
			return exitOK
		}
		if len(list) == 0 {
			fmt.Fprintln(e.stdout, "No sensitive call is awaiting a decision.")
			return exitOK
		}
		for _, it := range list {
			fmt.Fprintf(e.stdout, "id:       %s\nanalyst:  %s\ntool:     %s\nbackend:  %s\ndeadline: %s\narguments:\n%s\n\n",
				it.ID, visible.Escape(it.Subject), visible.Escape(it.Tool), visible.Escape(it.Upstream),
				opTime(it.Deadline), string(it.Args))
		}
		fmt.Fprintf(e.stdout, "Forward with %s, or drop with %s.\n", e.cmd("hold forward"), e.cmd("hold drop"))
		return exitOK
	})
}

func holdForwardDrop(sub string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs, configPath := opFlagSet("hold "+sub, stderr)
	var argsFile *string
	if sub == "forward" {
		argsFile = fs.String("args", "", "forward with the edited JSON arguments read from this file (- for standard input)")
	}
	positional, code, ok := parseInterspersedWith(fs, args, stdout, stderr, holdUsage)
	if !ok {
		return code
	}
	if len(positional) != 1 {
		fmt.Fprintf(stderr, "hold %s takes exactly one argument: the hold id\n", sub)
		return exitCannotRun
	}
	actor, err := cliActor()
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return exitCannotRun
	}
	var replacement []byte
	if sub == "forward" && *argsFile != "" {
		replacement, err = readArgsFile(*argsFile, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "reading -args: %v\n", err)
			return exitCannotRun
		}
	}
	id := positional[0]
	return opRun(*configPath, stdout, stderr, func(e *opEnv) int {
		client, ok := holdInterceptClient(e)
		if !ok {
			return exitCannotRun
		}
		if sub == "forward" {
			err = client.Forward(e.ctx(), id, actor.Identity(), replacement)
		} else {
			err = client.Drop(e.ctx(), id, actor.Identity())
		}
		if err != nil {
			fmt.Fprintf(e.stderr, "hold %s: %s\n", sub, cliInterceptErr(err))
			if errors.Is(err, intercept.ErrNotFound) || errors.Is(err, intercept.ErrBadReplacement) {
				return exitProblem
			}
			return exitCannotRun
		}
		verb := "forwarded"
		if sub == "drop" {
			verb = "dropped"
		}
		if sub == "forward" && len(replacement) > 0 {
			verb = "forwarded with edited arguments"
		}
		fmt.Fprintf(e.stdout, "Held call %s; the audit trail carries the decision.\n", verb)
		return exitOK
	})
}

// readArgsFile reads the edited argument body from path, or from in when path
// is "-". The gateway validates that it is JSON; this only reads the bytes,
// bounded by the gateway's replacement cap so a huge file is refused here
// rather than on the wire.
func readArgsFile(path string, in io.Reader) ([]byte, error) {
	limit := int64(gateway.MaxReplacementBytes) + 1
	if path == "-" {
		return io.ReadAll(io.LimitReader(in, limit))
	}
	f, err := os.Open(path) // #nosec G304 G703 -- an operator's own file, named on the command line
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// cliInterceptErr turns an intercept client error into one line for a person.
func cliInterceptErr(err error) string {
	switch {
	case errors.Is(err, intercept.ErrUnavailable):
		return "the interceptor channel is unreachable: is serve running, on this configuration, with [hold] intercept_socket set?"
	case errors.Is(err, intercept.ErrNotFound):
		return "no active intercept with that id; it was decided, expired, or the gateway restarted. Nothing changed."
	case errors.Is(err, intercept.ErrBadReplacement):
		return "the edited arguments are not valid JSON; nothing was forwarded and the call is still parked."
	default:
		return err.Error()
	}
}

// holds returns the pending-hold mirror store, wired to SQLite. The concrete
// adapter, like e.health(): `hold list` reads it directly (design/adr/0066),
// with no serving process.
func (e *opEnv) holds() *holdssqlite.Store { return holdssqlite.New(e.db) }

// holdJSON is the -json shape of one pending hold. The full id and args hash,
// never abbreviated, so a script can match exactly.
type holdJSON struct {
	ID       string    `json:"id"`
	Subject  string    `json:"subject"`
	Tool     string    `json:"tool"`
	Upstream string    `json:"upstream"`
	ArgsHash string    `json:"args_hash"`
	Created  time.Time `json:"created"`
	Deadline time.Time `json:"deadline"`
}

func holdList(args []string, stdout, stderr io.Writer) int {
	fs, configPath := opFlagSet("hold list", stderr)
	asJSON := fs.Bool("json", false, "print JSON instead of an aligned table")
	if code, ok := opParse(fs, args, stdout, stderr, holdUsage); !ok {
		return code
	}
	if !opNoArgs(fs, stderr, holdUsage) {
		return exitCannotRun
	}
	return opRun(*configPath, stdout, stderr, func(e *opEnv) int {
		return runHoldList(e, *asJSON)
	})
}

func runHoldList(e *opEnv, asJSON bool) int {
	views, err := e.holds().List(e.ctx())
	if err != nil {
		fmt.Fprintf(e.stderr, "pending holds: %v\n", err)
		return exitCannotRun
	}
	if asJSON {
		out := make([]holdJSON, 0, len(views))
		for _, v := range views {
			out = append(out, holdJSON{ID: v.ID, Subject: v.Subject, Tool: v.Tool, Upstream: v.Upstream,
				ArgsHash: v.ArgsHash, Created: v.Created, Deadline: v.Deadline})
		}
		if err := opJSON(e.stdout, out); err != nil {
			fmt.Fprintf(e.stderr, "writing json: %v\n", err)
			return exitCannotRun
		}
		return exitOK
	}
	// Empty is the healthy state of a hold queue -- no sensitive call is
	// waiting on anyone -- so it is exit 0, like access list.
	if len(views) == 0 {
		fmt.Fprintln(e.stdout, "No sensitive call is awaiting a decision.")
		return exitOK
	}
	tw := opTable(e.stdout)
	fmt.Fprintln(tw, "ID\tANALYST\tTOOL\tDEADLINE\tARGS")
	for _, v := range views {
		// The analyst, tool and upstream come from a backend's advertisement
		// and the caller's token: escape them, as the other list commands do.
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			opShortHash(v.ID), visible.Escape(v.Subject), visible.Escape(v.Tool), opTime(v.Deadline), opShortHash(v.ArgsHash))
	}
	if !opFlushTable(tw, e.stderr) {
		return exitProblem
	}
	fmt.Fprintf(e.stdout, "\n%d %s awaiting a decision. Approve with %s, or deny with %s.\n",
		len(views), opPlural(len(views), "call is", "calls are"),
		e.cmd("hold approve"), e.cmd("hold deny"))
	return exitOK
}

func holdDecision(sub string, args []string, stdout, stderr io.Writer) int {
	fs, configPath := opFlagSet("hold "+sub, stderr)
	wait := fs.Duration("wait", defaultCLIServeWait, "how long to wait for serve's answer")
	asJSON := fs.Bool("json", false, "print the answer as JSON")
	positional, code, ok := parseInterspersedWith(fs, args, stdout, stderr, holdUsage)
	if !ok {
		return code
	}
	switch {
	case len(positional) != 1:
		fmt.Fprintf(stderr, "%s takes exactly one argument: the hold id\n\n", "hold "+sub)
		holdUsage(stderr)
		return exitCannotRun
	case *wait <= 0:
		fmt.Fprint(stderr, "-wait must be positive\n")
		return exitCannotRun
	}
	actor, err := cliActor()
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return exitCannotRun
	}
	id := positional[0]
	return opRun(*configPath, stdout, stderr, func(e *opEnv) int {
		cfg := e.cfg
		svc, err := newAdminService(e.db, func() (*config.Config, error) { return cfg, nil }, e.stderr, e.configPath, newLogger(io.Discard),
			func(d *admin.Deps) { d.ServeWait = *wait })
		if err != nil {
			fmt.Fprintf(e.stderr, "%v\n", err)
			return exitCannotRun
		}
		ctx, cancel := context.WithTimeout(e.ctx(), *wait+10*time.Second)
		defer cancel()
		var res adminapi.ServeRequest
		if sub == "approve" {
			res, err = svc.ApproveHold(ctx, actor, id)
		} else {
			res, err = svc.DenyHold(ctx, actor, id)
		}
		if err != nil {
			fmt.Fprintf(e.stderr, "hold %s: %s\n", sub, cliErrText(err))
			return exitCannotRun
		}
		if *asJSON {
			if err := opJSON(e.stdout, res); err != nil {
				fmt.Fprintf(e.stderr, "writing json: %v\n", err)
				return exitCannotRun
			}
		} else {
			printHoldDecision(e.stdout, sub, res)
		}
		switch {
		case res.State != adminapi.ServeStateDone:
			return exitProblem
		case res.Outcome != adminapi.ServeOutcomeApplied:
			return exitProblem
		}
		return exitOK
	})
}

// printHoldDecision renders a hold decision's answer for a person.
func printHoldDecision(w io.Writer, sub string, r adminapi.ServeRequest) {
	switch {
	case r.State != adminapi.ServeStateDone:
		fmt.Fprintf(w, "Request %d (hold %s) is PENDING: serve was rung and has not answered yet.\n", r.ID, sub)
	case r.Outcome == adminapi.ServeOutcomeApplied:
		fmt.Fprintf(w, "Request %d (hold %s): delivered.\n", r.ID, sub)
	case r.Refusal == adminapi.RefusalHoldNotPending:
		fmt.Fprintf(w, "Request %d (hold %s): not pending; nothing changed.\n", r.ID, sub)
	default:
		fmt.Fprintf(w, "Request %d (hold %s): REFUSED (%s).\n", r.ID, sub, r.Refusal)
	}
	for _, m := range r.Messages {
		fmt.Fprintln(w, oneLine(m))
	}
	for _, wn := range r.Warnings {
		if wn.Code == adminapi.WarnAuditWriteFailed {
			fmt.Fprintf(w, "WARNING: %s\n", oneLine(wn.Message))
		}
	}
}
