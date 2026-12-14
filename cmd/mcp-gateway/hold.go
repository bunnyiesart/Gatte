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
	"fmt"
	"io"
	"time"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/internal/config"
	holdssqlite "github.com/bunnyiesart/Gatte/internal/holds/sqlite"
	"github.com/bunnyiesart/Gatte/internal/visible"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

func cmdHold(args []string, stdout, stderr io.Writer) int {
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

A sensitive tool call the operator opted in to holding (design/adr/0066) is
parked between the gateway's allowed record and the forward, until it is
approved, denied, or its deadline passes. The wait is fail-closed: only an
approval forwards; a denial, a timeout and a caller that hangs up all refuse.

list reads the queue from the database, with no running gateway: the held
calls awaiting a decision, each with the analyst, the tool and the deadline.
The full id is in -json and is what approve and deny name.

approve and deny reach the RUNNING gateway, through a row it takes on SIGHUP
(like reload and redial): the decision is delivered to the goroutine blocked
on the call, which no database row could do. serve writes the operator-
attributed (acts-tool) hold-decision audit row, so the decision is on the
trail. A hold that is no longer pending -- already decided, expired, or lost
to a restart -- is reported "not pending"; nothing changed.

-wait is how long to wait for serve's answer; serve takes the decision later
if it is busy, and "pending" is printed.

Exit codes: 0 ok, 1 ran and found a problem (a decision refused or still
pending), 2 could not run (serve is not running on this database, or the file
does not load here).
`)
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
