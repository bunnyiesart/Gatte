// Command mcp-gateway is the gateway binary: one MCP endpoint in front of
// every registered upstream, plus the operator surface that administers
// it.
//
// This is the composition root. Per the fitness function in
// internal/fitness, it is the *only* package permitted to wire a concrete
// adapter -- everything else depends on a port interface. That rule is
// what makes this file the single place the system stops being libraries
// and becomes a program.
//
// Subcommands:
//
//	serve                     run the gateway
//	upstream list|register|update|deregister|maintenance|redial
//	tool list|show|review|approve|revoke  Tool Quarantine
//	sign                      sign a registry entry
//	audit                     read the Audit Trail
//	quota list|usage          per-analyst quota: the policy, and the counters
//	resources list            per-managed-backend CPU, memory and disk sample
//	access block|unblock|list per-analyst kill switch
//	maintenance on|off|list   planned maintenance (upstream maintenance for one backend)
//	reload                    apply the reloadable configuration to the running serve
//	hold list|approve|deny    per-call hold-and-approve queue
//	admin                     the management API, over a UNIX socket
//	ui                        the web console (not in a -tags nofront build)
//	check                     offline checks of the configuration and the host's files
//	backup | restore          a consistent copy of the database, and the way back
//	version
//
// Exit codes follow the convention the rest of this project's tooling
// uses (harden.py, jm, lab/probe): 0 ok, 1 the command ran and found a
// problem, 2 the command could not run -- bad usage, unreadable config,
// unreachable dependency.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	accesssqlite "github.com/bunnyiesart/Gatte/internal/access/sqlite"
	auditsqlite "github.com/bunnyiesart/Gatte/internal/audit/sqlite"
	"github.com/bunnyiesart/Gatte/internal/config"
	controlsqlite "github.com/bunnyiesart/Gatte/internal/control/sqlite"
	healthsqlite "github.com/bunnyiesart/Gatte/internal/health/sqlite"
	historysqlite "github.com/bunnyiesart/Gatte/internal/history/sqlite"
	holdssqlite "github.com/bunnyiesart/Gatte/internal/holds/sqlite"
	quarantinesqlite "github.com/bunnyiesart/Gatte/internal/quarantine/sqlite"
	quotasqlite "github.com/bunnyiesart/Gatte/internal/quota/sqlite"
	registrysqlite "github.com/bunnyiesart/Gatte/internal/registry/sqlite"
	resourcesqlite "github.com/bunnyiesart/Gatte/internal/resource/sqlite"
	signersqlite "github.com/bunnyiesart/Gatte/internal/signer/sqlite"
	"github.com/bunnyiesart/Gatte/internal/store"
)

// Exit codes. See the package doc.
const (
	exitOK        = 0
	exitProblem   = 1
	exitCannotRun = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main's testable body: it returns an exit code rather than
// calling os.Exit, so the whole dispatch can be exercised by tests.
func run(args []string, stdout, stderr io.Writer) int {
	return runWithStdin(args, os.Stdin, stdout, stderr)
}

// runWithStdin is run with the standard input made explicit, for the one
// command that reads it (admin -audit-writer).
func runWithStdin(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitCannotRun
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "serve":
		return cmdServe(rest, stdout, stderr)
	case "upstream":
		return cmdUpstream(rest, stdout, stderr)
	case "catalog":
		return cmdCatalog(rest, stdout, stderr)
	case "tool":
		return cmdTool(rest, stdout, stderr)
	case "sign":
		return cmdSign(rest, stdout, stderr)
	case "audit":
		return cmdAudit(rest, stdout, stderr)
	case "quota":
		return cmdQuota(rest, stdout, stderr)
	case "resources":
		return cmdResources(rest, stdout, stderr)
	case "access":
		return cmdAccess(rest, stdout, stderr)
	case "profile":
		return cmdProfile(rest, stdout, stderr)
	case "maintenance":
		return cmdMaintenance(rest, stdout, stderr)
	case "reload":
		return cmdReload(rest, stdout, stderr)
	case "hold":
		return cmdHold(rest, stdin, stdout, stderr)
	case "admin":
		return cmdAdmin(rest, stdin, stdout, stderr)
	case "ui":
		return cmdUI(rest, stdout, stderr)
	case "tui":
		return cmdTUI(rest, stdout, stderr)
	case "check":
		return cmdCheck(rest, stdout, stderr)
	case "backup":
		return cmdBackup(rest, stdout, stderr)
	case "restore":
		return cmdRestore(rest, stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version())
		return exitOK
	case "-h", "--help", "help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", cmd)
		usage(stderr)
		return exitCannotRun
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `mcp-gateway -- one authenticated MCP endpoint in front of the SOC's backends

Usage:
  mcp-gateway <command> [flags]

Commands:
  serve        Run the gateway.
  upstream     Register, list, update or deregister a backend MCP server.
  catalog      Import a Docker MCP catalog entry as a managed oci upstream.
  tool         List quarantined tools; review and approve one or a backend's set, or revoke.
  sign         Sign a registry entry so the gateway will serve it.
  audit        Read the audit trail.
  quota        Show the declared limits and what each analyst has spent.
  resources    Show each managed backend's last CPU, memory and disk sample.
  access       Block or unblock one analyst at once, or list who is blocked.
  profile      Create, show, edit or delete a security containment profile.
  maintenance  Announce planned maintenance of the whole gateway, or list it.
  reload       Apply [[role]], [group_to_role] and [quota] to the running gateway.
  hold         List sensitive calls held for a decision, or approve or deny one.
  admin        Serve the management API on a UNIX socket (for the fronts).
  ui           Serve the operator console as a web page on loopback.
  tui          Draw the operator console in this terminal.
  check        Check the configuration and this host's files offline, with the fix for each problem.
  backup       Write a consistent copy of the database while serve runs.
  restore      Replace the database with a checked backup, with serve stopped.
  version      Print the build version.

Every command except sign -generate-key takes -config (default:
mcp-gateway.toml). See config.example.toml for a documented
configuration file.

Exit codes: 0 ok, 1 ran and found a problem, 2 could not run.
`)
}

// openStore opens the SQLite file named by the config and migrates every
// component's schema.
//
// All eight migrations live here, together, deliberately: a component
// whose table is missing fails at the first query, deep inside a request,
// rather than at startup. Running them all from the composition root
// means an operator learns about a broken database when they start the
// process. internal/fitness enforces the "all": every /sqlite adapter that
// exports a Migrate must be named in this map, because forgetting one is
// invisible in every test that builds its own database and shows up only
// on the host that has been running since before the component existed.
//
// Before any migration, the schema guard (design/adr/0045 item 3): a file
// written by a newer binary is refused untouched, because a migration run
// by an older binary over a newer schema is exactly the write nobody
// tested. After them, the file records the schema this binary wrote.
func openStore(cfg *config.Config) (*sql.DB, error) {
	return openStorePath(cfg.Database)
}

// openStorePath is openStore for a file the configuration does not name:
// the staging copy restore checks before it swaps it in.
func openStorePath(dbPath string) (*sql.DB, error) {
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	if _, err := store.CheckSchema(context.Background(), db); err != nil {
		db.Close()
		return nil, err
	}
	for name, migrate := range map[string]func(*sql.DB) error{
		"upstream registry": registrysqlite.Migrate,
		"audit trail":       auditsqlite.Migrate,
		"tool quarantine":   quarantinesqlite.Migrate,
		"entry signatures":  signersqlite.Migrate,
		"quota counters":    quotasqlite.Migrate,
		"blocked subjects":  accesssqlite.Migrate,
		"backend health":    healthsqlite.Migrate,
		"serve requests":    controlsqlite.Migrate,
		"pending holds":     holdssqlite.Migrate,
		"call history":      historysqlite.Migrate,
		"backend resources": resourcesqlite.Migrate,
	} {
		if err := migrate(db); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate %s: %w", name, err)
		}
	}
	if err := store.RecordSchema(context.Background(), db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// loadConfig reads and validates the configuration file.
func loadConfig(path string, stderr io.Writer) (*config.Config, bool) {
	cfg, err := config.Load(path)
	if err != nil {
		// config.Load's errors already start with "config:"; adding the
		// prefix again printed it twice.
		fmt.Fprintln(stderr, err)
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "\nNo configuration file at %q. Copy config.example.toml and edit it.\n", path)
		}
		return nil, false
	}
	return cfg, true
}

// newLogger builds the structured logger. Text rather than JSON by
// default: the first reader of these lines is a person tailing a log
// during an incident, not a shipper.
func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// signalContext returns a context cancelled on SIGINT or SIGTERM, so a
// shutdown closes upstream connections rather than orphaning
// subprocesses.
func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// version is the build identity. Overridden at link time with -ldflags
// "-X main.buildVersion=...".
var buildVersion = "dev"

func version() string {
	return "mcp-gateway " + buildIdentity() + " (database schema " + strconv.Itoa(store.SchemaVersion) + ")"
}

// buildIdentity is buildVersion, plus the source revision the Go toolchain
// stamped into the binary when it was built from a checkout: `make build`
// sets no -X, and "dev" alone cannot tell two binaries apart in the boot
// row of the trail (design/adr/0045 item 3).
func buildIdentity() string {
	id := buildVersion
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return id
	}
	var rev string
	var dirty bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" || strings.Contains(id, rev[:min(12, len(rev))]) {
		return id
	}
	id += "+" + rev[:min(12, len(rev))]
	if dirty {
		id += "-dirty"
	}
	return id
}
