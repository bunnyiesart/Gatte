package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bunnyiesart/Gatte/internal/access"
	"github.com/bunnyiesart/Gatte/internal/access/oidc"
	"github.com/bunnyiesart/Gatte/internal/admin/adminhttp"
	"github.com/bunnyiesart/Gatte/internal/audit"
	auditjsonl "github.com/bunnyiesart/Gatte/internal/audit/jsonl"
	auditsqlite "github.com/bunnyiesart/Gatte/internal/audit/sqlite"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/internal/control"
	controlsqlite "github.com/bunnyiesart/Gatte/internal/control/sqlite"
	"github.com/bunnyiesart/Gatte/internal/gateway"
	"github.com/bunnyiesart/Gatte/internal/gateway/httpapi"
	healthsqlite "github.com/bunnyiesart/Gatte/internal/health/sqlite"
	holdssqlite "github.com/bunnyiesart/Gatte/internal/holds/sqlite"
	"github.com/bunnyiesart/Gatte/internal/intercept"
	"github.com/bunnyiesart/Gatte/internal/quarantine"
	quarantinesqlite "github.com/bunnyiesart/Gatte/internal/quarantine/sqlite"
	"github.com/bunnyiesart/Gatte/internal/quota"
	quotasqlite "github.com/bunnyiesart/Gatte/internal/quota/sqlite"
	"github.com/bunnyiesart/Gatte/internal/registry"
	registrysqlite "github.com/bunnyiesart/Gatte/internal/registry/sqlite"
	"github.com/bunnyiesart/Gatte/internal/resource"
	resourcepodman "github.com/bunnyiesart/Gatte/internal/resource/podman"
	resourcesqlite "github.com/bunnyiesart/Gatte/internal/resource/sqlite"
	"github.com/bunnyiesart/Gatte/internal/signer"
	signersqlite "github.com/bunnyiesart/Gatte/internal/signer/sqlite"
	"github.com/bunnyiesart/Gatte/internal/store"
	"github.com/bunnyiesart/Gatte/internal/vault/sopsage"
)

// defaultConfigPath is where -config looks when the operator does not say.
// Relative on purpose: the deployment passes an absolute path explicitly
// (see config.example.toml's header), and a default that silently found a
// file in /usr/local/etc would make "which file is in effect?" ambiguous.
const defaultConfigPath = "mcp-gateway.toml"

// shutdownTimeout bounds the graceful HTTP shutdown.
//
// It is deliberately short. Everything after it -- gateway.Close, which
// reaps the upstream subprocesses -- must still run, and a service manager
// that gives up on us and sends SIGKILL is the one outcome that orphans
// those children. Better to cut an in-flight tool call than to leak a
// process per restart.
const shutdownTimeout = 15 * time.Second

// refreshTimeout bounds one round of periodic re-observation: a
// `tools/list` against each connected upstream (gateway.Refresh).
//
// It is the same order as the startup connect and for the same reason -- a
// backend that accepts the request and then stalls must not hold the loop
// forever. If it is exceeded, the upstreams that did answer are refreshed
// and the ones that did not keep their previous observation, which is
// exactly what Refresh does with any other listing failure.
//
// Ticks that arrive while a refresh is still running are dropped rather
// than queued (the loop is a single goroutine calling Refresh
// synchronously), so a refresh interval shorter than this cannot pile
// overlapping rounds onto the backends.
const refreshTimeout = 30 * time.Second

// reconcileTimeout bounds one round of registry reconciliation
// (gateway.Reconcile): one registry read, plus a dial for every upstream
// that is registered and not connected.
//
// Longer than refreshTimeout because the work is different: a refresh
// talks to processes that are already running, while this one may have to
// spawn them, and a backend that takes fifteen seconds to come up is a
// slow backend rather than a broken one. It is still bounded, for the
// reason refreshTimeout is: a dial that never returns must not stop the
// next round from happening.
const reconcileTimeout = 60 * time.Second

// registryRetryEvery is how often the loop retries while the fleet is
// suspended -- that is, while the Upstream Registry cannot be read and
// ADR-0004's fail-closed rule means nothing is being served.
//
// This is the "retry curto, da ordem de segundos" that ADR-0004 decided in
// August 2026 and that nothing implemented until ADR-0020. It is a
// constant rather than a configuration key on purpose: it is not a policy
// an operator tunes, it is how fast a gateway that is currently serving
// nobody notices that it can start again. Nothing is being served while it
// applies, so the cost of the shorter interval is one registry read every
// five seconds during an outage.
//
// While suspended the loop does NOT refresh: re-observing tool
// definitions for a fleet that is serving nothing buys nothing, and
// hammering every backend with a tools/list every five seconds during a
// disk incident is the opposite of what the operator needs.
const registryRetryEvery = 5 * time.Second

// readHeaderTimeout bounds how long a client may take to send its request
// headers. Set, unlike ReadTimeout and WriteTimeout, because MCP over
// streamable HTTP legitimately holds a response open for the length of a
// tool call, while no legitimate client takes ten seconds to send a header
// line.
const readHeaderTimeout = 10 * time.Second

// cmdServe runs the gateway: it builds every adapter from the
// configuration file, brings the registered upstreams up, and serves the
// MCP endpoint until a signal arrives.
//
// It returns exitCannotRun for any failure before the listener is serving
// (unreadable config, undecryptable vault, unreachable IdP, unreadable
// registry, an address already in use) and exitOK for a clean shutdown.
func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	// Discarded and Usage neutered for the reason opFlagSet gives: the flag
	// package renders -h and a parse error through the same writer, and
	// opParse is where the two are told apart.
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	configPath := fs.String("config", defaultConfigPath, "path to the TOML configuration file")
	// serve builds its own flag set rather than using opFlagSet -- it takes
	// no other operator flags -- so its usage renderer is written out here.
	// It still goes through opParse, which is what maps -h onto exit 0 and
	// onto stdout.
	usage := func(w io.Writer) {
		fmt.Fprint(w, "Usage: mcp-gateway serve [-config path]\n\nRuns the gateway until SIGINT or SIGTERM. SIGHUP (or `mcp-gateway reload`)\nre-reads [[role]], [group_to_role] and [quota] without a restart.\n\nFlags:\n")
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
	}
	if code, ok := opParse(fs, args, stdout, stderr, usage); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "serve: unexpected argument %q\n", fs.Arg(0))
		usage(stderr)
		return exitCannotRun
	}

	cfg, ok := loadConfig(*configPath, stderr)
	if !ok {
		return exitCannotRun
	}

	// The operator log goes to stderr so that stdout stays free for the
	// subcommands that print data a person or a script consumes.
	logger := newLogger(stderr)

	// Installed before anything is built, so a signal during a slow
	// startup (an IdP that accepts the connection and stalls, twenty
	// upstreams being dialed) cancels it instead of being ignored until
	// the listener is up.
	ctx, stop := signalContext()
	defer stop()
	// SIGHUP is installed as early as SIGTERM, for the same reason and one
	// more: its default action ends the process, and a reload rung during
	// a slow startup must be queued, not fatal (design/adr/0044).
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	stack, err := buildServer(ctx, cfg, logger)
	if err != nil {
		// The message, not the config: nothing here prints the parsed
		// configuration, and the errors below are written by components
		// whose contracts already forbid echoing a credential.
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return exitCannotRun
	}
	defer stack.close()
	stack.hup = hup
	if abs, err := filepath.Abs(*configPath); err == nil {
		stack.configPath = abs
	} else {
		stack.configPath = *configPath
	}
	stack.announce(ctx, logger)

	return stack.run(ctx, logger)
}

// serveStack is one fully wired gateway process: the HTTP server, the
// listener it was given, the Gateway behind it, what an operator should be
// told at startup, and the teardown for everything acquired along the way.
//
// It exists so that cmdServe -- which blocks until a signal and is
// therefore awkward to test -- contains no wiring, and every wiring
// decision is reachable from a test through buildServer.
type serveStack struct {
	server   *http.Server
	listener net.Listener
	gateway  *gateway.Gateway
	summary  startupSummary

	// Per-backend resource accounting (design/adr/0072). resources reads the
	// host for the live managed containers; resourceState persists the last
	// sample for the management backend to read. BOTH nil where there is no
	// podman -- the published image, this Mac -- so the round's measure step
	// is skipped and the feature is absent, exactly as FeatureOCIRegister is.
	resources     resource.Reader
	resourceState resource.StateStore
	// resourceMemLimit is the --memory ceiling in bytes from [oci], stamped
	// onto each measured sample because the ceiling is the operator's config,
	// not something re-read from the runtime (design/adr/0072 §2). 0 when it
	// could not be parsed, which leaves MemLimitBytes unset.
	resourceMemLimit uint64

	// The interceptor's loopback channel (design/adr/0070), both nil when no
	// [hold] intercept_socket is configured: interceptSrv answers inspect and
	// forward/drop from the live hold registry, over interceptListener.
	interceptSrv      *intercept.Server
	interceptListener net.Listener

	// refreshEvery is how often the connected upstreams are re-observed.
	// Always positive -- config.Validate refuses anything else, because
	// there is deliberately no value that turns re-observation off.
	refreshEvery time.Duration

	// maxResultBytes is the ceiling on one tool result, as the Gateway was
	// built with it. Always positive, for the same reason and by the same
	// rule as refreshEvery (design/adr/0014).
	maxResultBytes int64

	// siem is the SIEM-facing audit recorder, or nil when no sink is
	// configured. The maintenance loop emits the operational heartbeat
	// through it (design/adr/0021); with no sink the heartbeat still
	// happens, in the log only.
	siem *auditjsonl.Recorder

	// boot is when this process started. It goes into every heartbeat, so
	// a restart is one field's difference in the SIEM rather than
	// something inferred from counters resetting.
	boot time.Time

	// lastBeat and beatSuspended are what keep a suspension from turning
	// the heartbeat into a flood. While the fleet is suspended the loop
	// ticks every registryRetryEvery (5s), and a beat per tick would be
	// 720 lines an hour into the same file, the same disk and the same
	// SIEM stream -- during the disk incident that caused the suspension.
	// ADR-0021 budgets twelve an hour and the alert window is sized in
	// refresh intervals, so the flood would also falsify both.
	//
	// Touched only from the maintenance loop and from run() before that
	// loop starts, in that order, so they need no lock.
	lastBeat      time.Time
	beatSuspended bool

	// closers release what buildServer acquired, and are run in reverse.
	closers []func()

	// The reload and redial of design/adr/0044. hup delivers SIGHUP (nil
	// outside cmdServe: nothing rings a test's stack); control is the
	// request table; cfg is the configuration in force, whose reloadable
	// part a reload replaces; configPath is the file a reload re-reads
	// (set by cmdServe); quotaStore is the counter a new quota gate is
	// built over, and quotaSelf the caller's-own-counters reader it is
	// joined to (design/adr/0042 item 3), so a reloaded gate keeps
	// answering gatte.status; audit is the recorder the operator rows go
	// through.
	hup        <-chan os.Signal
	control    control.Store
	cfg        *config.Config
	configPath string
	quotaStore quota.Store
	quotaSelf  quota.SelfReader
	audit      audit.Recorder
	// blocks is the blocklist the round sweeps for blocks whose end has
	// passed (design/adr/0046); nil outside buildServer.
	blocks expiringBlocks
}

// close releases every resource the stack holds. It is safe to call more
// than once and after run: gateway.Close is idempotent by contract, and
// closing an already-closed database or listener is a no-op error this
// path has nothing to do with.
func (s *serveStack) close() {
	for i := len(s.closers) - 1; i >= 0; i-- {
		s.closers[i]()
	}
}

// buildServer wires the whole system from cfg and returns it ready to
// serve. Nothing is listening for requests yet -- the listener is bound
// (so that a busy port is a startup failure rather than a surprise a
// second later) but not being served.
//
// ctx bounds startup only: the vault's sops subprocess, OIDC discovery,
// and the connect to every upstream. Cancelling it after buildServer
// returns does not disable the verifier (see oidc.New) and does not close
// the upstreams (see gwstdio.Dialer.Dial).
//
// On any error it releases whatever it had already acquired and returns
// nil, so a caller that gets an error has nothing to clean up.
func buildServer(ctx context.Context, cfg *config.Config, logger *slog.Logger) (*serveStack, error) {
	stack := &serveStack{boot: time.Now()}
	fail := func(err error) (*serveStack, error) {
		stack.close()
		return nil, err
	}

	// First line, before anything can fail: an operator reading a log that
	// stops three lines down still learns which address this process was
	// told to expose and whether signature enforcement is on.
	stack.maxResultBytes = cfg.Response.MaxResultBytes()
	logger.Info("mcp-gateway: starting",
		slog.String("version", buildIdentity()),
		slog.Int("schema", store.SchemaVersion),
		slog.String("listen", cfg.Listen),
		slog.Bool("require_signed", cfg.Signer.SignaturesRequired()),
		// Stated at boot because a result refused for size looks, from the
		// analyst's side, exactly like a backend that broke. Whoever is
		// paged needs the number it hit, and the alternative is reading it
		// out of a config file they may not have in front of them.
		slog.Int64("max_result_bytes", stack.maxResultBytes),
	)
	// Before anything is opened, spawned or connected: if this process must
	// not be reachable, finding that out after building the whole stack
	// would mean spawning every upstream subprocess only to exit.
	//
	// config.Validate applies the same predicate, so a file that loaded has
	// already passed it; this is the composition root refusing to act on a
	// Config nobody validated rather than a second opinion about the rule.
	if err := config.RequireLoopbackBind(cfg.Listen); err != nil {
		return fail(err)
	}

	db, err := openStore(cfg)
	if err != nil {
		return fail(err)
	}
	stack.closers = append(stack.closers, func() { _ = db.Close() })

	// Per-call holds are live only while the goroutine that parked each one
	// is blocked on it (design/adr/0066). A row left by a dead process can
	// never be resolved, so the mirror starts empty and in step with the
	// fresh in-memory registry.
	if err := holdssqlite.ClearStale(db); err != nil {
		return fail(fmt.Errorf("pending holds: %w", err))
	}

	reg := registrysqlite.New(db)
	quar := quarantinesqlite.New(db)
	sigs := signersqlite.New(db)

	// Opened here rather than lazily on the first record: the operator who
	// asked for the sink is present at startup and absent at 03:00, and a
	// sink that cannot be opened is something only they can fix. See
	// auditRecorder for why this one failure is fatal while every failure
	// of the same sink at request time is not.
	aud, siem, closeAudit, err := auditRecorder(cfg, db, logger)
	if err != nil {
		return fail(fmt.Errorf("audit trail: %w", err))
	}
	stack.siem = siem
	stack.closers = append(stack.closers, closeAudit)

	// The GELF copy of the trail (design/adr/0029), outermost, so it only
	// ever sees a record the trail accepted. Its closer is registered on
	// the next line and, the list being LIFO, runs after the HTTP drain and
	// gateway.Close -- the sink is still alive to ship what those produce.
	sink, err := newTelemetrySink(cfg, logger)
	if err != nil {
		return fail(fmt.Errorf("telemetry: %w", err))
	}
	stack.closers = append(stack.closers, func() {
		if err := sink.Close(); err != nil {
			logger.Warn("mcp-gateway: telemetry close", slog.String("detail", err.Error()))
		}
	})
	aud = telemetryRecorder{Recorder: aud, sink: sink}
	logTelemetry(logger, cfg, sink.Stats())

	// The boot row (design/adr/0045 item 3): which binary, on which
	// schema, started serving this trail. Through the whole recorder, so
	// the SIEM gets it too, and before the vault or any backend, so a boot
	// that fails later is still on the trail with its version.
	if err := recordBoot(ctx, aud, stack.boot); err != nil {
		return fail(fmt.Errorf("audit trail: the boot row could not be written: %w", err))
	}

	// Credential Vault. sopsage deliberately discards sops's stderr and
	// never wraps the decrypted bytes into an error, because both can echo
	// fragments of the plaintext; the error is passed through here
	// unchanged rather than being "improved" with anything from the file.
	credentials, err := sopsage.New(ctx, cfg.Vault.SecretsFile, cfg.Vault.AgeKeyFile,
		// The vault re-reads its file when that file changes (ADR-0023),
		// and a re-read that FAILS is otherwise invisible: Resolve keeps
		// answering from the last good copy, so nothing downstream sees an
		// error. This is the only place that failure is ever said out loud.
		//
		// At Error, not Warn: the gateway is serving credentials it can no
		// longer confirm, a rotation performed in this window will not be
		// noticed, and the drift warning -- the whole point of ADR-0023 --
		// is inert until the file is readable again. Edge-triggered inside
		// the adapter, so this is one line per incident, not one per dial.
		sopsage.WithReloadErrorHandler(func(err error) {
			logger.Error("mcp-gateway: the credential vault could not be re-read",
				slog.String("secrets_file", cfg.Vault.SecretsFile),
				slog.String("detail", err.Error()))
		}),
	)
	if err != nil {
		return fail(fmt.Errorf("credential vault: %w", err))
	}

	// Discovery happens here, once, so an unreachable or misconfigured IdP
	// is a loud startup failure rather than a 401 for every analyst in the
	// middle of an incident.
	verifier, err := oidc.New(ctx, oidc.Config{
		Issuer:      cfg.OIDC.Issuer,
		Audience:    cfg.OIDC.Audience,
		GroupsClaim: cfg.OIDC.GroupsClaim,
		Logger:      logger,
	})
	if err != nil {
		return fail(err)
	}

	policy, err := cfg.ToAccessPolicy()
	if err != nil {
		return fail(err)
	}

	// The per-analyst quota (design/adr/0030-quota-por-analista.md). The
	// limit comes from the file and the counter from the database, and they
	// meet here: the plan carries what the operator declared, the store
	// holds what has been spent, and the Gate is what Dispatch consults.
	//
	// A file with no [[quota.provider]] block yields an EMPTY plan, and an
	// empty plan is still wired. That is deliberate: quota.NewGate refuses
	// a nil plan or a nil store precisely so that "no quota" cannot be
	// spelled as a port somebody forgot to pass, which is how the control
	// would come to be off on a host nobody suspected. An empty plan admits
	// every call without touching the counter, so the gateway behaves as it
	// did before the quota existed.
	//
	// Note which half of the component is handed to the Gateway. The Gate
	// holds a quota.Store, which can only reserve; the console's read port
	// (quota.Reader) is a different interface over the same adapter and is
	// wired in operator.go alone. The request path cannot read a counter
	// -- with one exception, made narrow on purpose: gatte.status reports
	// the CALLER's own use of each budget through quota.SelfReader, one
	// analyst per question, reached only through Gate.Standing with the
	// request's verified subject (design/adr/0042 item 3; a fitness
	// function pins that call site).
	quotaPlan, err := cfg.ToQuotaPlan()
	if err != nil {
		return fail(err)
	}
	stack.cfg = cfg
	quotaCounters := quotasqlite.New(db)
	stack.quotaStore = quotaCounters
	stack.quotaSelf = quotaCounters
	stack.control = controlsqlite.New(db)
	stack.audit = aud
	quotaGate, err := stack.quotaGate(quotaPlan)
	if err != nil {
		return fail(fmt.Errorf("quota: %w", err))
	}

	// The trust anchor. Config.Validate has already decoded these once and
	// refused a malformed entry, so a failure here is a wiring bug rather
	// than an operator's typo -- but it is still reported instead of
	// dropped, because the alternative is a gateway that starts with an
	// emptier trusted set than the file says.
	trusted, err := cfg.Signer.TrustedPublicKeys()
	if err != nil {
		return fail(fmt.Errorf("signer: %w", err))
	}
	sigVerifier, err := signer.NewVerifier(trusted)
	if err != nil {
		return fail(fmt.Errorf("signer: %w", err))
	}

	// design/adr/0034 item 4. Loud at every boot, so the opt-in cannot
	// become the quiet default of a deployment that has podman.
	if cfg.Upstreams.AllowCredentialedStdio {
		logger.Warn("[upstreams] allow_credentialed_stdio = true: stdio upstreams receive credentials and run as this "+
			"gateway's own user, where they can read the whole vault; run them as -transport oci instead where podman exists",
			"adr", "design/adr/0034")
	}

	gw, err := gateway.New(gateway.Config{
		Registry:   reg,
		Vault:      credentials,
		Quarantine: quar,
		Audit:      aud,
		Policy:     policy,
		// The kill switch (design/adr/0031). The Gateway is handed the
		// read-only port; `mcp-gateway access` holds the one that writes,
		// over the same file, so a block reaches this process on the next
		// request with nothing to reload.
		Blocklist: stack.blocklist(db),
		Quota:     quotaGate,
		// The vault goes to the dialer as well as to the Gateway: the
		// Gateway resolves the names a stdio/oci entry declares before it
		// dials, while the http adapter re-resolves its one secret on every
		// call (ADR-0047 §5), so it needs the provider itself.
		Dialer: newTransportDialer(cfg, credentials),
		// Wiring these is GAB-18 plus ADR-0010, and they are the reason
		// gateway.verifyEntry exists: without a Store the gateway checks no
		// entry's integrity at all, and without a Verifier it would check
		// each signature against the key that arrived with it, which checks
		// nothing.
		Signatures:    sigs,
		Verifier:      sigVerifier,
		RequireSigned: cfg.Signer.SignaturesRequired(),
		// design/adr/0014. The Gateway resolves a missing or nonsensical
		// value to its own default, so this cannot switch the ceiling off;
		// passing it explicitly is what makes the configured number the one
		// in effect rather than the one in the file.
		MaxResultBytes: stack.maxResultBytes,
		// The per-call ceiling (ADR-0025), passed explicitly for the reason
		// the line above is: the Gateway resolves an unset value to its own
		// default, and passing it here is what makes the configured number
		// the one in effect rather than the one in the file.
		CallTimeout: cfg.Response.CallTimeoutOrDefault(),
		// The per-analyst concurrency cap (ADR-0035), explicit for the same
		// reason.
		MaxConcurrentCallsPerAnalyst: cfg.Response.MaxConcurrentCallsOrDefault(),
		// The per-call hold-and-approve interceptor (design/adr/0066). The
		// opt-in list and the timers come from reviewed TOML; the mirror is
		// the same file. Empty held_tools holds nothing, so an installation
		// that configures no hold behaves exactly as before.
		HeldTools:                 cfg.Hold.Tools,
		HoldTimeout:               cfg.Hold.HoldTimeoutOrDefault(),
		MaxPendingHoldsPerAnalyst: cfg.Hold.MaxPendingOrDefault(),
		HoldsStore:                holdssqlite.New(db),
		After:                     time.After,
		Logger:                    logger,
		// Backend health and planned maintenance (design/adr/0041): the
		// Gateway reads maintenance per call and writes what it observes,
		// over the same file the management backend reads it from.
		Maintenance:   healthsqlite.New(db),
		State:         healthsqlite.New(db),
		Stop:          healthsqlite.New(db),
		RoundInterval: cfg.Quarantine.RefreshEvery(),
		Boot:          stack.boot,
	})
	if err != nil {
		return fail(err)
	}
	stack.gateway = gw
	stack.closers = append(stack.closers, func() { _ = gw.Close() })

	// Per-backend resource accounting (design/adr/0072). Wired only where the
	// oci transport can actually run -- podman on PATH -- the same gate as
	// FeatureOCIRegister (design/adr/0059 §3): on the published image (no
	// podman) both ports stay nil, the round skips the measure step, and the
	// management backend advertises no resource feature. The state store is
	// the same database the management backend reads from. The memory ceiling
	// is the operator's [oci] value, read once here and stamped onto each
	// sample, because the reader deliberately does not re-read it from the
	// runtime.
	if podmanOnPath(exec.LookPath) == nil {
		stack.resourceState = resourcesqlite.New(db)
		stack.resources = resourcepodman.New("")
		if limit, ok := ociLimits(cfg.OCI).MemoryBytes(); ok {
			stack.resourceMemLimit = limit
		}
	}

	// The interceptor's loopback channel (design/adr/0070): opened only when
	// the operator configured a socket path, and bound here so a bad path is
	// a startup failure rather than a surprise later. Gated to the operator
	// group, exactly like the operator socket, and its directory chain is
	// checked the same way. When off, holds are still approved/denied over
	// the SIGHUP control path; only inspect-and-edit is unavailable.
	if path := cfg.Hold.InterceptSocket; path != "" {
		opGID, err := groupID(cfg.Admin.OperatorGroup)
		if err != nil {
			return fail(fmt.Errorf("[admin] operator_group %q: %w", cfg.Admin.OperatorGroup, err))
		}
		p := adminhttp.SocketPolicy{Group: -1, Mode: 0o600, SelfUID: uint32(adminGeteuid()), OwnDirOK: true, Trusted: adminhttp.RootOnly}
		if opGID != nil {
			p.Group, p.Mode = int(*opGID), 0o660
		}
		ln, err := adminhttp.Listen(path, p)
		if err != nil {
			return fail(fmt.Errorf("interceptor socket: %w", err))
		}
		stack.interceptListener = ln
		stack.closers = append(stack.closers, func() { _ = ln.Close() })
		stack.interceptSrv = intercept.NewServer(intercept.Options{
			Holds: gw, ServiceUID: uint32(adminGeteuid()), OperatorGID: opGID, Log: logger,
		})
	}

	connectCtx, cancelConnect := context.WithTimeout(ctx, config.DefaultConnectTimeout)
	defer cancelConnect()

	// Taken before Connect and used to tell this boot's tool observations
	// from the ones already in the database. See countTools.
	startedAt := time.Now()

	connErr := gw.Connect(connectCtx)
	if errors.Is(connErr, gateway.ErrQuotaMisconfigured) {
		// Fatal, and the second Connect failure that is. A quota account
		// naming an upstream that is absent, or an unbudgeted entry carrying
		// a budgeted entry's credential, means a third party's budget the
		// operator believes is protected is being spent uncounted -- and
		// unlike a backend that will not dial, it cannot come right on its
		// own: it is two files on disk disagreeing. Serving anyway would make
		// the fix wait for somebody to notice, which for a quota means
		// waiting for the provider to start answering 429 to the whole team.
		return fail(fmt.Errorf("quota policy does not match the upstream registry: %w", connErr))
	}
	if errors.Is(connErr, gateway.ErrRegistryUnavailable) {
		// Fatal, like the quota disagreement above. ADR-0004's
		// fail-closed rule means the routing table is empty and will stay
		// empty; a process that listens on the port and serves nothing to
		// everybody is worse than one that refuses to start, because only
		// the second is visible to whoever restarted it.
		return fail(fmt.Errorf("upstream registry unreadable, so nothing can be served: %w", connErr))
	}
	// Everything else Connect reports is partial by construction: some
	// backends are up, some are not, and taking the whole SOC's gateway
	// offline for one broken backend would be a self-inflicted outage.
	// gateway.Connect has already logged each failure with its detail; the
	// summary below names them together so the count is legible.

	handler, err := httpapi.New(httpapi.Config{
		Gateway:  gw,
		Verifier: verifier,
		Policy:   policy,
		// The gateway's resource identifier is its OIDC audience. httpapi
		// cannot check that the two agree -- Verifier is an opaque
		// interface -- so passing the same value from one config field is
		// what makes them agree.
		// The roles in the log line come from the policy in force, which
		// a reload swaps (design/adr/0044).
		CurrentPolicy:        gw.Policy,
		Resource:             cfg.OIDC.Audience,
		AuthorizationServers: cfg.OIDC.AuthorizationServers,
		// The scopes a client with none of its own configured requests
		// (design/adr/0042 item 1): in the metadata and in the challenge.
		ScopesSupported: cfg.OIDC.ScopesSupported,
		// The operator's lines for analysts' models (ADR-0042 item 3).
		Contact:       cfg.Analyst.Contact,
		BackendNotes:  cfg.Analyst.BackendNotes,
		ServerName:    "mcp-gateway",
		ServerVersion: buildVersion,
		Logger:        logger,
		// Left at false: an http:// resource identifier is an instruction
		// to clients to put bearer tokens on the wire in cleartext, and
		// there is deliberately no config key to switch that off.
	})
	if err != nil {
		return fail(err)
	}

	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fail(fmt.Errorf("listen on %s: %w", cfg.Listen, err))
	}
	stack.listener = listener
	stack.closers = append(stack.closers, func() { _ = listener.Close() })

	stack.server = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       2 * time.Minute,
		// net/http's own logger would otherwise write to the standard
		// logger, bypassing the structured handler entirely.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	stack.refreshEvery = cfg.Quarantine.RefreshEvery()
	// ctx, not connectCtx: connectCtx's budget belongs to Connect and is
	// routinely all of it -- one upstream that never answers tools/list
	// spends the lot -- so a summary built on it went silent in exactly the
	// case it is for. newStartupSummary bounds its own reads either way;
	// passing the startup context rather than the spent one keeps the
	// argument honest about what it is.
	stack.summary = newStartupSummary(ctx, cfg, listener.Addr().String(), reg, quar, startedAt, connErr)
	return stack, nil
}

// auditRecorder returns the Audit Trail port, plus the teardown for
// whatever it had to open.
//
// It returns the PORT, audit.Recorder, and never an adapter type. This is
// the one package allowed to name an adapter (internal/fitness enforces
// it), and naming one is not a reason for the rest of the wiring to depend
// on which one it is -- which is the same rule opEnv's accessors in
// operator.go follow, and the reason gateway.Config did not have to change
// for any of this.
//
// Without [audit.siem] this is exactly the recorder it has always been:
// the SQLite adapter, handed over unwrapped. Nothing else moves, and the
// trail has no external anchor -- which, per ADR-0015's correction of
// 11 Sep 2026, leaves more open than the tail item 6 named: an edit that
// re-chains forward verifies clean too.
//
// With it, the SQLite recorder is decorated: every record is written
// durably FIRST and emitted to the local JSONL file only after that write
// committed (design/adr/0017 item 1). The order is what makes the two
// copies diverge in one direction only -- a line in the SIEM with no row
// on disk means the row was removed, while a row with no line means the
// shipper is behind.
//
// # Why a failure here is fatal and the same failure later is not
//
// The two are the same file and deliberately not the same event. An
// operator asked for this sink and, at startup, is the person who can act
// on it being unavailable -- a typo in the path, a directory that does not
// exist, a jail without the mount. At request time nobody is: the disk
// filled at 03:00, the analyst is mid-incident, and refusing the call
// would convert an availability fault into a denial. jsonl.Recorder
// guarantees that second half itself (it logs at ERROR and returns nil);
// this function is only responsible for the first.
// The second return value is the SIEM-facing recorder itself, or nil when
// no sink is configured. It is returned as its concrete type rather than
// recovered later with a type assertion because the maintenance loop needs
// something the audit.Recorder port deliberately does not carry -- the
// heartbeat (design/adr/0021) -- and an assertion in the loop would make
// "is the sink on?" a question answered in two places.
func auditRecorder(cfg *config.Config, db *sql.DB, logger *slog.Logger) (audit.Recorder, *auditjsonl.Recorder, func(), error) {
	// *auditsqlite.Recorder, which satisfies audit.ChainedRecorder -- the
	// narrow second port ADR-0017 item 3 added so the decorator can read
	// the hash the write actually produced without re-reading the head
	// outside the transaction that computed it.
	inner := auditsqlite.New(db)
	if !cfg.Audit.SIEM.Enabled() {
		return inner, nil, func() {}, nil
	}

	sink, err := auditjsonl.OpenFile(cfg.Audit.SIEM.Path)
	if err != nil {
		return nil, nil, nil, err
	}
	rec, err := auditjsonl.New(inner, sink, cfg.Audit.SIEM.Chain, logger)
	if err != nil {
		// Closed rather than leaked: the caller gets an error and nothing
		// to clean up, which is buildServer's contract for every other
		// resource too.
		_ = sink.Close()
		return nil, nil, nil, err
	}
	return rec, rec, func() { _ = sink.Close() }, nil
}

// run serves until ctx is cancelled by a signal, then shuts down.
//
// The shutdown order is the point of this function: stop accepting and
// drain in-flight requests first, then close the Gateway. Closing the
// Gateway first would kill the upstream a request in flight is talking to;
// not closing it at all would leave one orphaned subprocess per registered
// stdio upstream per restart, which is the kind of leak that stays
// invisible until the host runs out of processes.
func (s *serveStack) run(ctx context.Context, logger *slog.Logger) int {
	s.summary.log(logger)

	// One before the loop's first tick. Two reasons, and neither is
	// tidiness: an alert on "no heartbeat in N minutes" needs a baseline
	// the moment the process exists rather than one refresh interval
	// later, and a restart -- the event that makes a rotated credential
	// take effect -- should show up in the SIEM when it happens and not
	// five minutes afterwards.
	s.heartbeat(ctx, logger)

	// Started before the listener accepts anything: the first analyst call
	// and the first re-observation are independent, and there is no reason
	// to serve for one interval with the loop not yet running.
	//
	// Its own cancel, derived from ctx, so that both ways out of this
	// function stop it -- the signal path cancels ctx, and the
	// server-died path below cancels this. Waiting for it to exit before
	// returning is not tidiness: run's caller closes the database on the
	// way out, and a refresh still writing observations into a closed
	// database is a confusing error at the worst possible moment.
	refreshCtx, stopRefresh := context.WithCancel(ctx)
	refreshDone := make(chan struct{})
	go func() {
		defer close(refreshDone)
		s.refreshLoop(refreshCtx, logger)
	}()
	defer func() {
		stopRefresh()
		<-refreshDone
	}()

	// The interceptor's loopback channel (design/adr/0070), when configured.
	// Its own cancel derived from ctx so a shutdown stops it, and run waits
	// for it to exit before returning, like the refresh loop: its listener is
	// closed on the way out, and a handler still touching the gateway after
	// gateway.Close would be a confusing error at the worst moment.
	if s.interceptSrv != nil {
		interceptCtx, stopIntercept := context.WithCancel(ctx)
		interceptDone := make(chan struct{})
		go func() {
			defer close(interceptDone)
			if err := s.interceptSrv.Serve(interceptCtx, s.interceptListener); err != nil {
				logger.Error("mcp-gateway: the interceptor channel stopped", slog.String("detail", err.Error()))
			}
		}()
		defer func() {
			stopIntercept()
			<-interceptDone
		}()
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- s.server.Serve(s.listener) }()

	select {
	case err := <-serveErr:
		// The server stopped without being asked to. Nothing is being
		// served, so this is "could not run", not "ran and found a
		// problem".
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("mcp-gateway: stopped serving", slog.String("detail", err.Error()))
			return exitCannotRun
		}
		return exitOK
	case <-ctx.Done():
	}

	logger.Info("mcp-gateway: signal received, shutting down",
		slog.Duration("grace", shutdownTimeout))

	// context.Background, not ctx: ctx is already cancelled -- that is why
	// we are here -- and a shutdown context derived from it would expire
	// immediately, turning every graceful shutdown into an abrupt one.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	code := exitOK
	if err := s.server.Shutdown(shutdownCtx); err != nil {
		logger.Error("mcp-gateway: HTTP shutdown did not complete; connections were cut",
			slog.String("detail", err.Error()))
		code = exitProblem
	}
	// Unconditional, even when the shutdown above failed: the subprocesses
	// exist either way and this is the only thing that reaps them.
	if err := s.gateway.Close(); err != nil {
		logger.Error("mcp-gateway: closing upstreams", slog.String("detail", err.Error()))
		code = exitProblem
	}

	logger.Info("mcp-gateway: stopped")
	return code
}

// refreshLoop runs one maintenance round every refreshEvery until ctx is
// cancelled: reconcile the fleet against the Upstream Registry, re-observe
// what the connected upstreams advertise, then report credential drift.
//
// The three answer three different questions -- "are these the right
// backends?", "are they still offering what we approved?", and "are they
// still running on the credentials the vault holds?" -- and they ride one
// tick because all three bound a window rather than closing one.
//
// The registry step is ADR-0020 and came last, years of ADR-time after the
// decision it implements: ADR-0004 decided in August 2026 that an
// unreadable registry fails closed with a short retry, and until this loop
// gained a Reconcile call there was no retry, no re-read, and therefore no
// behaviour at all for the scenario that ADR exists for.
//
// This loop is the whole of GAB-23's fix at the process level, and what it
// exists to prevent is worth stating where somebody will read it while
// deciding whether to keep it. Before it, quarantine.Store.Observe was
// reachable only from gateway.Connect, and Connect ran once, at boot: a
// backend that rewrote an approved tool's description was re-measured only
// when a human restarted the process, which for a SOC gateway can be weeks.
// The control built to catch rug pulls (OWASP MCP03) could not fire while
// the gateway was doing its job.
//
// **The window is not closed, only bounded.** Between two ticks a tool
// poisoned upstream is still served under its old approval, for up to
// quarantine.refresh_interval. Shortening it means lowering the interval
// and paying one `tools/list` per upstream more often. That is the trade
// ADR-0013 makes explicitly; it is not a bug and there is no version of
// this that reaches zero.
//
// A failed round changes nothing and brings nothing down -- see
// gateway.Refresh -- so this loop never stops on an error. It logs and
// waits for the next tick, because the alternative (a loop that gives up
// after a bad night) is a security control that silently stopped.
func (s *serveStack) refreshLoop(ctx context.Context, logger *slog.Logger) {
	logger.Info("mcp-gateway: reconciling the registry and re-observing upstream tool definitions periodically",
		slog.Duration("every", s.refreshEvery),
		slog.Duration("timeout", refreshTimeout),
		slog.Duration("registry_retry_when_unreadable", registryRetryEvery),
	)

	// A timer rather than a ticker, because the interval is not constant:
	// while the fleet is suspended the loop retries at registryRetryEvery
	// instead. Resetting after the work also means the interval is a rest
	// between rounds rather than a schedule a slow round can fall behind
	// and then chase with back-to-back rounds.
	timer := time.NewTimer(s.refreshEvery)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-s.hup:
			// SIGHUP (design/adr/0044): the operator's pending requests,
			// or a reload attributed to the signal when there are none.
			// When they ran a round out of turn, the next one is scheduled
			// from it, as after any round -- including the short retry of
			// a suspension that round found.
			stop, next := s.handleControl(ctx, logger)
			if stop {
				return
			}
			if next > 0 {
				timer.Reset(next)
			}
			continue
		}
		next, stop := s.round(ctx, logger)
		if stop {
			return
		}
		timer.Reset(next)
	}
}

// round is one maintenance round: reconcile the fleet against the
// registry, re-observe the connected upstreams, report credential drift
// and beat. It returns how long to rest before the next one, and stop
// when the Gateway is closed. A reload or a redial (design/adr/0044) runs
// one out of turn, from the same goroutine, so two rounds never overlap.
func (s *serveStack) round(ctx context.Context, logger *slog.Logger) (next time.Duration, stop bool) {
	// The registry first: settling which backends should be connected
	// before asking the connected ones what they advertise is the
	// order ADR-0020 item 2 requires -- an upstream registered since
	// the last round is dialed here and discovered by the Refresh
	// below, on the same tick.
	reconcileCtx, cancelReconcile := context.WithTimeout(ctx, reconcileTimeout)
	reconcileErr := s.gateway.Reconcile(reconcileCtx)
	cancelReconcile()

	switch {
	case reconcileErr == nil:
	case errors.Is(reconcileErr, gateway.ErrClosed):
		return 0, true
	case errors.Is(reconcileErr, gateway.ErrRegistryUnavailable):
		// Fail closed (ADR-0004): nothing is being served until a
		// later round reads the registry. Said at Error every round,
		// not once, because this is the state serve.go's boot path
		// calls worse than refusing to start -- a process holding the
		// port and serving nobody -- and a single line at the moment
		// it began would be off the top of the operator's screen by
		// the time anyone looked.
		logger.Error("mcp-gateway: the upstream registry cannot be read, so NOTHING is being served; upstream connections are kept and this will be retried",
			slog.Duration("retry_in", registryRetryEvery),
			slog.String("detail", reconcileErr.Error()))
		// Emitted on this path too, and it is the path that needs it
		// most: a suspended gateway is up, answering, and serving
		// nobody, and the heartbeat carrying suspended=true is the
		// difference between that being visible in the SIEM and being
		// visible only to whoever is reading the log right then.
		s.heartbeat(ctx, logger)
		return registryRetryEvery, false
	case errors.Is(reconcileErr, gateway.ErrQuotaMisconfigured):
		// Not a suspension: everything already connected keeps serving.
		// But the fleet cannot grow -- nothing registered, changed or
		// found dead is brought up -- until the registry and the
		// [quota] section agree again, which only an operator can make
		// happen (design/adr/0030). Said at Error every round for the
		// reason the case above gives. The Refresh below still runs, so
		// what is connected stays observed.
		logger.Error("mcp-gateway: the quota policy and the upstream registry disagree, so no upstream is being brought up until they agree; see `mcp-gateway quota list`",
			slog.String("detail", reconcileErr.Error()))
	default:
		// Partial by construction, like Refresh's: one upstream that
		// would not dial, or an entry refused by its own contract or
		// its signature. gateway.Reconcile has logged each with its
		// detail.
		logger.Error("mcp-gateway: some upstreams could not be reconciled against the registry; they will be retried next round",
			slog.String("detail", reconcileErr.Error()))
	}

	// Bounded, and derived from ctx so a shutdown cuts a round in
	// flight rather than waiting for a stalled backend to answer.
	refreshCtx, cancel := context.WithTimeout(ctx, refreshTimeout)
	err := s.gateway.Refresh(refreshCtx)
	cancel()

	switch {
	case err == nil:
	case errors.Is(err, gateway.ErrClosed):
		// Shutdown won the race with this tick. Nothing to report and
		// nothing left to refresh.
		return 0, true
	default:
		// Partial by construction: gateway.Refresh has already logged
		// each upstream's own failure with its detail, and every
		// upstream that did answer has been re-observed. One line here
		// so the failure is visible as a recurring event rather than
		// only as scattered per-upstream errors.
		logger.Error("mcp-gateway: some upstreams were not re-observed; their previous tool definitions and quarantine state stand",
			slog.String("detail", err.Error()))
	}

	// Rides the same tick as the re-observation, and for the same
	// reason: both answer "is what we are serving still what we
	// think?", and both bound a window rather than closing one.
	//
	// Run even when Refresh above failed. The two are independent --
	// a backend that would not answer `tools/list` says nothing about
	// whether its credential was rotated underneath it -- and a
	// rotation is exactly the kind of thing somebody does during the
	// incident that also makes a backend flaky.
	// Its OWN context, derived from ctx. refreshCtx was cancelled the
	// moment Refresh returned, a dozen lines above, so passing it here
	// handed the drift check a context that was already dead. Nothing
	// failed visibly only because the vault in use does not consult
	// it -- the check was one ctx-honouring vault.Provider away from
	// reporting no drift, forever, while looking like it ran.
	driftCtx, driftCancel := context.WithTimeout(ctx, refreshTimeout)
	s.reportCredentialDrift(driftCtx, logger)
	driftCancel()

	// A block's end is enforced at admission already; this records it
	// (design/adr/0046).
	expireCtx, expireCancel := context.WithTimeout(ctx, refreshTimeout)
	s.expireBlocks(expireCtx, logger)
	expireCancel()

	// Per-backend resource accounting (design/adr/0072), after the fleet and
	// its health are settled and before the heartbeat, so the sample is of the
	// fleet this round just reconciled. Local, bounded and never fatal: a
	// reader that cannot answer logs and leaves the last sample standing.
	// Skipped entirely where there is no podman (both ports nil).
	s.measureResources(ctx, logger)

	s.heartbeat(ctx, logger)

	return s.refreshEvery, false
}

// heartbeat says, once per round, that this process is alive and what it
// has been doing -- to the log always, and to the SIEM sink when one is
// configured (design/adr/0021).
//
// # Why a gateway that is doing nothing has to say so
//
// Every other line this system emits is caused by an analyst. A quiet
// gateway is therefore indistinguishable, from the SIEM's side, from a
// dead one, a suspended one, and one whose shipper stopped -- and all
// four look exactly like a quiet night. There was no alert that could be
// written against that, which is what WORKFLOW.md listed as still manual.
// This is the positive signal whose ABSENCE is the alert.
//
// It rides the same tick as reconciliation and re-observation because the
// numbers it carries are the ones those two rounds just settled.
//
// A sink failure is loud and nothing else: no analyst is waiting on a
// heartbeat, so unlike an audit record there is no availability trade to
// make here -- but the log line below still happens, because the half of
// the signal that does not depend on a writable file is worth keeping.
func (s *serveStack) heartbeat(ctx context.Context, logger *slog.Logger) {
	st := s.gateway.Status()

	// A suspension is announced the moment it starts and then at the normal
	// cadence, not at the retry cadence. The first beat of a suspension is
	// the signal; the next four hundred are the incident writing to the
	// disk that is already the problem.
	if st.Suspended && s.beatSuspended && time.Since(s.lastBeat) < s.refreshEvery {
		return
	}
	s.lastBeat, s.beatSuspended = time.Now(), st.Suspended

	// The quarantine's backlog rides the beat (design/adr/0032): a changed
	// count above zero is a rug pull nobody has answered. Unreadable is -1,
	// never 0, because 0 is the all-clear.
	backlog := gateway.Backlog{Pending: -1, Changed: -1}
	blCtx, blCancel := context.WithTimeout(ctx, refreshTimeout)
	if b, err := s.gateway.Backlog(blCtx); err != nil {
		logger.Error("mcp-gateway: heartbeat could not read the quarantine backlog; pending and changed are reported as -1",
			slog.String("detail", err.Error()))
	} else {
		backlog = b
	}
	blCancel()

	// Backend states ride the beat too (design/adr/0041 item 7): counts
	// only, and -1 / unknown when the maintenance table is unreadable.
	mCtx, mCancel := context.WithTimeout(ctx, refreshTimeout)
	inMaintenance, gatewayMaintenance := s.gateway.MaintenanceCounts(mCtx)
	mCancel()

	attrs := []any{
		slog.Int("backends_up", st.BackendsUp),
		slog.Int("backends_reconnecting", st.BackendsReconnecting),
		slog.Int("backends_down", st.BackendsDown),
		slog.Int("backends_stopped", st.BackendsStopped),
		slog.Int("backends_maintenance", inMaintenance),
		slog.String("gateway_maintenance", gatewayMaintenance),
		slog.Uint64("allowed", st.Allowed),
		slog.Uint64("denied", st.Denied),
		slog.Uint64("failed", st.Failed),
		slog.Int("upstreams", st.Upstreams),
		slog.Int("tools", st.Tools),
		slog.Bool("suspended", st.Suspended),
		slog.Int("pending", backlog.Pending),
		slog.Int("changed", backlog.Changed),
		slog.Duration("uptime", time.Since(s.boot).Truncate(time.Second)),
	}

	if s.siem == nil {
		// No sink: the numbers still reach an operator, and `head` and
		// `records` are deliberately absent rather than reported as empty
		// and zero -- there is no sink for them to describe.
		logger.Info("mcp-gateway: heartbeat", attrs...)
		return
	}

	hb, err := s.siem.Heartbeat(ctx, auditjsonl.Stats{
		Boot:      s.boot,
		Now:       time.Now(),
		Allowed:   st.Allowed,
		Denied:    st.Denied,
		Failed:    st.Failed,
		Upstreams: st.Upstreams,
		Tools:     st.Tools,
		Suspended: st.Suspended,
		Pending:   backlog.Pending,
		Changed:   backlog.Changed,

		BackendsUp:           st.BackendsUp,
		BackendsReconnecting: st.BackendsReconnecting,
		BackendsDown:         st.BackendsDown,
		BackendsStopped:      st.BackendsStopped,
		BackendsMaintenance:  inMaintenance,
		GatewayMaintenance:   gatewayMaintenance,
	})
	attrs = append(attrs,
		slog.String("chain", hb.Chain),
		slog.String("head", hb.Head),
		slog.Uint64("records", hb.Records),
	)
	if err != nil {
		// The same class of failure as a record that could not be emitted,
		// and said in the same terms: what is behind is the SIEM's copy,
		// and with the heartbeat missing so is the only signal that would
		// have shown it.
		logger.Error("mcp-gateway: heartbeat NOT emitted to the SIEM sink -- an alert on missing heartbeats will fire for a gateway that is actually running",
			append(attrs, slog.String("detail", err.Error()))...)
		return
	}
	logger.Info("mcp-gateway: heartbeat", attrs...)
}

// reportCredentialDrift says, once per tick, which connected upstreams are
// still running on a credential the vault no longer holds.
//
// It is a Warn and not an Error because nothing is broken: the upstream is
// serving fine, on the old value. That is precisely the problem -- see
// gateway.CredentialDrift. The operator's remedy is `upstream redial NAME`
// (design/adr/0044), or a restart; there is deliberately no automatic
// reconnect here, because silently re-dialing a backend during an incident
// is a bigger decision than this loop is entitled to make.
func (s *serveStack) reportCredentialDrift(ctx context.Context, logger *slog.Logger) {
	// A dead context here means the check cannot have run, and the danger
	// is that "no drift reported" and "drift never looked for" are the same
	// silence. Say which one happened, and say it at Error: a rotation
	// going unnoticed is what this whole loop exists to prevent.
	if err := ctx.Err(); err != nil {
		logger.Error("mcp-gateway: credential drift was NOT checked this tick -- the check was handed an expired context, "+
			"so a rotated credential still in use would go unreported",
			slog.String("detail", err.Error()))
		return
	}

	drift := s.gateway.CredentialDrift(ctx)
	if len(drift) == 0 {
		return
	}

	// Upstream name and variable name only. Neither is a secret, and
	// nothing derived from a value appears here or anywhere else.
	pairs := make([]string, 0, len(drift))
	for _, d := range drift {
		pairs = append(pairs, d.Upstream+"."+d.VarName)
	}
	logger.Warn("mcp-gateway: a credential was rotated in the vault but the connected upstream is STILL USING THE OLD VALUE -- rotation takes effect at the next dial: run `mcp-gateway upstream redial NAME` for each upstream named (or restart the gateway) to make it real",
		slog.Any("credentials", pairs),
		slog.Int("count", len(pairs)),
	)
}

// startupSummary is what an operator is told once the process is about to
// serve: enough to answer "is this thing actually working, and how
// exposed is it?" without reading the configuration file.
type startupSummary struct {
	// Addr is the bound address, resolved -- so a configured port 0 shows
	// the port actually in use.
	Addr string
	// Loopback reports whether Addr is reachable only from this host.
	Loopback bool
	// UpstreamsRegistered is how many entries the Upstream Registry holds,
	// or -1 when that read did not return.
	UpstreamsRegistered int
	// UpstreamsFailed names the upstreams Connect reported a problem with.
	//
	// Empty carries TWO meanings and cannot tell them apart on its own:
	// none failed, and the registry read this list is derived from never
	// happened. UpstreamsRegistered < 0 is what separates them, and log
	// reports the second as -1 rather than as a count of zero -- see there.
	UpstreamsFailed []string
	// ToolsDiscovered is how many tools were observed during this boot's
	// Connect, and ToolsServable how many of those Tool Quarantine allows
	// to be listed and called.
	ToolsDiscovered int
	ToolsServable   int
	// RequireSigned mirrors the config setting. Reported prominently
	// because it is ADR-0006's declared debt: its state should be visible
	// in the log rather than only in a file.
	RequireSigned bool
	// TrustedKeys is how many public keys signatures are checked against
	// (ADR-0010). Reported alongside RequireSigned because the two only
	// mean anything together: "signatures required" says nothing until you
	// know required *by whom*, and a list that shrank to one during a
	// rotation is worth seeing before the last key is retired.
	TrustedKeys int
	// Roles is what each configured role reaches at this boot. See
	// roleReach.
	Roles []roleReach
	// UnregisteredGrants are the [role.grants] keys that address no entry
	// the Upstream Registry holds. See grantGap.
	UnregisteredGrants []grantGap
	// EmptyGrants are [role.grants] entries written with no tools. Legal,
	// reaching nothing, and reported by nothing until this field existed.
	EmptyGrants []grantGap
	// SharedCredentials are environment-variable names that more than one
	// registered upstream declares. See sharedCredential and GAB-32.
	SharedCredentials []sharedCredential
	// SIEMChain is the chain name lines are emitted under, empty when no
	// sink is configured, and SIEMPath the file they are appended to.
	//
	// Reported for the reason RequireSigned is: whether the audit trail
	// leaves this host at all decides whether the chain has an anchor --
	// and therefore whether tampering is detectable at all, not merely
	// whether truncation is (ADR-0015's 11 Sep 2026 correction). That is
	// not something an operator should have to infer from the absence of a
	// log line.
	SIEMChain string
	SIEMPath  string
}

// grantGap is one [role.grants] key that reaches no registered upstream --
// "reaches" as grantReaches defines it, which is not the same as "is not
// the name of one".
//
// It cannot be a load-time error. Upstreams live in the SQLite registry
// (ADR-0001) and opRun calls loadConfig -- and so Config.Validate --
// BEFORE openStore, deliberately, so that a wrong file fails without
// depending on the database opening at all. So this is a startup
// diagnostic, in the one place that holds both the file and the registry.
type grantGap struct {
	// Role is the role as the file names it.
	Role string
	// Backend is the grant key no registered upstream's tools fall under.
	Backend string
}

// unregisteredGrants finds every (role, backend) pair whose grant reaches
// no entry in the registry at all.
//
// Roles keep file order and backends are sorted, so two runs over one
// unchanged file produce the same list -- the same reason
// access.validateGrants sorts.
// emptyGrants lists the [role.grants] entries written with no tools.
//
// An empty list is LEGAL: the access package treats a staged grant as a
// deliberate shape, and refusing it would break a config someone wrote on
// purpose. But it reaches nothing, and it fell between every diagnostic
// here -- unregisteredGrants asks whether the backend is registered, and it
// is; the "role authorizes nothing" check counts roles with no grants, and
// this role has one. A grant that reaches nothing was the one kind nobody
// reported, which is the whole complaint.
//
// Its own function rather than a flag on grantGap, because it is a
// different complaint with a different fix: that one says "register the
// backend or drop the grant", this one says "the list is empty and you may
// have meant to fill it".
// sharedCredential is one environment-variable name that more than one
// registered upstream declares.
type sharedCredential struct {
	// VarName is the variable. Never a value -- the registry structurally
	// cannot hold one, which is why this type can exist at all.
	VarName string
	// Upstreams are the entries that declare it, sorted.
	Upstreams []string
}

// sharedCredentials finds environment-variable names declared by more than
// one upstream (GAB-32).
//
// # What is actually wrong, and what is not
//
// The vault is a flat map keyed by variable NAME, with no upstream
// dimension: a credential is identified by what the variable is called, not
// by which backend receives it. So two entries that both declare
// `API_TOKEN` cannot hold different values. One silently receives the
// other's credential.
//
// Per-upstream ISOLATION is not the problem and is not affected: resolveEnv
// builds each child environment from scratch from exactly one entry's
// declared names, so no upstream can see another's variables. The gap is
// naming, and its harm is entirely in what an operator believes.
//
// # Why this reports rather than refuses
//
// The obvious guard -- refuse at startup when two entries share a name --
// would be wrong here, and the lab fleet is the proof: all four mocks read
// MOCK_SECRET and MOCK_EXPECT by design, because a shared fixture value is
// exactly what they are for. Refusing would break a working deployment to
// prevent a mistake nobody made.
//
// What the ticket actually names as the harm is the SILENCE: "There is no
// error, no warning, and nothing in `upstream list` that would show it."
// That is what this closes. A share stays possible and becomes visible, so
// the fifth backend that happens to want a common variable name announces
// itself at the boot that introduces it, rather than at an authentication
// failure against the wrong service -- or, worse, a successful call made
// with the wrong identity.
//
// Keying the vault by (upstream, variable) is the structural fix and is a
// decision with a deployment cost (the secrets file's shape, and the
// provisioner that writes it), so it is an ADR and not a change smuggled
// in behind a diagnostic.
func sharedCredentials(entries []registry.UpstreamServer) []sharedCredential {
	byVar := map[string][]string{}
	for _, e := range entries {
		for _, name := range e.EnvVarNames {
			byVar[name] = append(byVar[name], e.Name)
		}
	}

	var shared []sharedCredential
	for _, name := range slices.Sorted(maps.Keys(byVar)) {
		ups := byVar[name]
		if len(ups) < 2 {
			continue
		}
		// One entry declaring the same name twice is a different defect and
		// not this one; dedupe so it cannot masquerade as a share.
		ups = slices.Compact(slices.Sorted(slices.Values(ups)))
		if len(ups) < 2 {
			continue
		}
		shared = append(shared, sharedCredential{VarName: name, Upstreams: ups})
	}
	return shared
}

func emptyGrants(roles []config.Role) []grantGap {
	var gaps []grantGap
	for _, r := range roles {
		for _, backend := range slices.Sorted(maps.Keys(r.Grants)) {
			if len(r.Grants[backend]) == 0 {
				gaps = append(gaps, grantGap{Role: r.Name, Backend: backend})
			}
		}
	}
	return gaps
}

func unregisteredGrants(roles []config.Role, entries []registry.UpstreamServer) []grantGap {
	var gaps []grantGap
	for _, r := range roles {
		for _, backend := range slices.Sorted(maps.Keys(r.Grants)) {
			reaches := slices.ContainsFunc(entries, func(e registry.UpstreamServer) bool {
				return grantReaches(backend, r.Grants[backend], e.Name)
			})
			if !reaches {
				gaps = append(gaps, grantGap{Role: r.Name, Backend: backend})
			}
		}
	}
	return gaps
}

// grantReaches reports whether one [role.grants] entry can address any
// tool of the registered upstream called entry.
//
// It is not string equality on the name, and that distinction is the whole
// of this function. access.Role.Allows matches a grant key as a prefix up
// to the namespace separator, so the grant `threatintel = ["*"]` addresses
// every tool of an upstream registered as `threatintel.staging`: the
// namespaced name `threatintel.staging.lookup_ip` begins with
// `threatintel.`. Comparing the key to entry names exactly finds no
// `threatintel` and reports a gap, and the warning this feeds then tells
// the operator, of a registry that holds an entry that key addresses, that
// there is "no upstream registered for" it.
//
// registry.UpstreamServer.Validate now refuses a name containing the
// separator, and gateway.Connect re-checks that contract on rows the
// store hands back, so such an entry cannot serve tools -- which is why
// the wrong reading no longer costs an operator a live grant they believe
// inert. It is still the wrong reading, and this diagnostic must not lean
// on a rule enforced in another package to make its own sentence true:
// the question is put to access.Role.Allows, the request path's own
// predicate, for the reason roleReaches gives. A diagnostic computed by a
// looser or narrower rule than the gate is a second opinion, free to
// disagree with the thing it reports on -- and this one disagreed in the
// same log line, printing "authorizes nothing" beside a `role reach` that
// counted those same tools as observed.
func grantReaches(backend string, ids []string, entry string) bool {
	if entry == backend {
		// Said first and without asking Allows, because it holds whatever
		// the list contains. An empty grant (`casemgmt = []`) addresses no
		// tool, but the backend it names IS registered, and the warning
		// this feeds says the opposite of that.
		return true
	}

	// Beyond an exact name only the gate can say, and it is asked with the
	// ids the grant actually names. A named id may not contain the
	// separator (access.ValidateRole refuses one), so `threatintel =
	// ["lookup_ip"]` genuinely cannot reach threatintel.staging, whose
	// remainder after the key is "staging.lookup_ip": only a wildcard
	// crosses the separator, and asking with access.GrantAll as the tool
	// id is how that is put to Allows -- any non-empty remainder answers
	// for a grant that covers every id its backend may ever advertise.
	probe := access.Role{Grants: map[string][]string{backend: ids}}
	for _, id := range ids {
		if probe.Allows(gateway.Namespaced(entry, id)) {
			return true
		}
	}
	return false
}

// roleReach is one role's answer to "does this actually grant anything?".
//
// It exists because a role can be perfectly well-formed and grant nothing
// at all. In the flat `tools` list matching is exact with no wildcard, so
// a role naming tools no connected upstream advertises authorizes an empty
// set -- no error, no log line, and the first report of it is an analyst
// denied mid-incident (GAB-30 item 3). config.Validate now refuses the
// common way to write that (an un-namespaced name), but it cannot refuse a
// correctly shaped name for a tool that is simply not there: a renamed
// backend tool, an upstream that did not come up, a typo inside the
// namespace.
//
// [role.grants] adds a second way to reach nothing and does not remove
// this one. A named grant misses the same way a flat name does; a `["*"]`
// grant over a backend that is not registered, or did not come up, reaches
// nothing while looking like the broadest permission in the file. See
// Wildcards and grantGap, which answer those two separately.
type roleReach struct {
	// Name is the role as the file names it.
	Name string
	// Granted is how many tools the file names for this role: the flat
	// `tools` list plus every tool id written under [role.grants].
	//
	// It counts only the FINITE half. A `["*"]` grant is not a number and
	// is deliberately not turned into one -- see Wildcards.
	Granted int
	// Wildcards are the backends this role granted with "*", rendered as
	// "backend:*".
	//
	// They are reported instead of counted. A wildcard grants every tool
	// its backend advertises now and later, so any count would be a
	// snapshot presented as a grant -- and this file already learned, from
	// AllowedTools, that pretending to enumerate a wildcard is the claim
	// without backing this project keeps refusing.
	Wildcards []string
	// Observed is how many of the tool names this gateway actually saw on a
	// connected upstream during this boot the role allows.
	//
	// With a wildcard grant it can exceed Granted, and that is the honest
	// reading rather than a bug: the role reaches more tools than the file
	// names, which is exactly what the wildcard was written to do.
	//
	// It is NOT how many are callable. Tool Quarantine approval is a
	// separate gate, and a tool that was observed but is still pending
	// counts here -- the question this answers is "do these names refer to
	// anything", not "may anyone call them".
	Observed int
}

// roleReaches resolves each role against the namespaced tool names this
// boot observed.
//
// Observation is decided by access.Role.Allows -- the very predicate the
// request path gates on -- rather than by a rule restated here. That
// matters more now than it did when a role was a flat list: a count
// computed by a looser (or narrower) rule than the gate would be a second
// opinion, free to disagree with the thing it is reporting on, and the
// per-backend form gives it far more room to disagree in.
//
// Before ADR-0016 this counted r.Tools and nothing else, so a role
// composed entirely of [role.grants] reported 0/0 -- indistinguishable
// from an empty role, invisible in the `role reach` line, and excluded
// from the dead-role warning that line exists to raise.
func roleReaches(roles []config.Role, observed map[string]bool) []roleReach {
	names := slices.Sorted(maps.Keys(observed))

	out := make([]roleReach, 0, len(roles))
	for _, r := range roles {
		reach := roleReach{Name: r.Name, Granted: len(r.Tools)}
		for _, backend := range slices.Sorted(maps.Keys(r.Grants)) {
			// "*" alongside names is refused by access.ValidateRole, so a
			// list holding it holds nothing else worth counting -- and if
			// one ever did, "*" already covers every name beside it.
			if slices.Contains(r.Grants[backend], access.GrantAll) {
				reach.Wildcards = append(reach.Wildcards, backend+":"+access.GrantAll)
				continue
			}
			reach.Granted += len(r.Grants[backend])
		}

		// The domain type, queried directly. config.Role mirrors it field
		// for field precisely so this conversion is the whole of the
		// translation, and Allows is then the same code the gate runs.
		// NonRead is carried although Allows is class-blind and never reads
		// it: a conversion that drops a marking is the silent drop ADR-0048
		// Decisão 5 names in reload.toAccess, and the next predicate added
		// here would inherit it.
		domain := access.Role{Name: r.Name, Tools: r.Tools, Grants: r.Grants, NonRead: r.NonRead}
		for _, name := range names {
			if domain.Allows(name) {
				reach.Observed++
			}
		}
		out = append(out, reach)
	}
	return out
}

// startupSummaryReadTimeout bounds the two local reads the summary makes.
// Small, because both are SQLite queries against a database this process
// already has open: a value long enough to matter would only ever be spent
// waiting for a store that is not going to answer, and the summary is a
// diagnostic that must not delay serving.
const startupSummaryReadTimeout = 5 * time.Second

// newStartupSummary gathers the counts. Every read here is best-effort:
// a summary that cannot be built must not stop a gateway that can serve,
// so a failing count is logged as unknown (-1) rather than returned.
//
// # Why the reads do not run on ctx
//
// Best-effort means the read is attempted, and an already-expired context
// is not an attempt. The caller is buildServer, which has just spent a
// deadline-bounded context on gw.Connect -- and Connect walks its entries
// sequentially on that one context with no per-entry sub-timeout, so a
// single upstream that accepts the spawn and never answers tools/list
// consumes the whole budget. Running these reads on that context made
// every one of them fail in exactly the situation the summary exists for:
// the operator was told upstreams_registered=-1 and nothing else -- not
// WHICH upstream hung, not that a role now reaches nothing, not that a
// grant addresses nothing. So the reads get their own small budget.
//
// ctx's cancellation is deliberately not inherited with it. The reads are
// two local queries bounded by startupSummaryReadTimeout, and a signal
// arriving mid-startup does not make "which backend did not come up" a
// less useful thing to have printed -- buildServer goes on to bind and
// return regardless. Values still pass through, so anything carried on
// ctx for tracing reaches the store.
func newStartupSummary(
	ctx context.Context,
	cfg *config.Config,
	addr string,
	reg registry.Repository,
	quar quarantine.Store,
	startedAt time.Time,
	connErr error,
) startupSummary {
	readCtx, cancelRead := context.WithTimeout(context.WithoutCancel(ctx), startupSummaryReadTimeout)
	defer cancelRead()

	s := startupSummary{
		Addr:                addr,
		Loopback:            config.IsLoopbackAddr(addr),
		UpstreamsRegistered: -1,
		ToolsDiscovered:     -1,
		ToolsServable:       -1,
		RequireSigned:       cfg.Signer.SignaturesRequired(),
		TrustedKeys:         len(cfg.Signer.TrustedKeys),
	}
	if cfg.Audit.SIEM.Enabled() {
		s.SIEMChain, s.SIEMPath = cfg.Audit.SIEM.Chain, cfg.Audit.SIEM.Path
	}

	if entries, err := reg.List(readCtx); err == nil {
		s.UpstreamsRegistered = len(entries)
		s.UpstreamsFailed = failedUpstreams(entries, connErr)
		// Inside this block, so a registry that could not be read reports
		// no gaps at all. With no entries to compare against, EVERY grant
		// would look unregistered -- the same reason the dead-role warning
		// below is suppressed when nothing was observed: a diagnostic that
		// fires hardest when its own input is missing teaches people to
		// ignore it.
		s.UnregisteredGrants = unregisteredGrants(cfg.Roles, entries)
		s.SharedCredentials = sharedCredentials(entries)
	}
	// OUTSIDE the block above, deliberately: an empty grant list is a fact
	// about the config file alone. It needs no registry to detect, so a
	// registry that could not be read must not also hide this.
	s.EmptyGrants = emptyGrants(cfg.Roles)
	if boot, err := countTools(readCtx, quar, startedAt); err == nil {
		s.ToolsDiscovered, s.ToolsServable = boot.Discovered, boot.Servable
		s.Roles = roleReaches(cfg.Roles, boot.Names)
	}
	return s
}

// log writes the summary. It is several lines rather than one because the
// two facts an operator most needs -- that this process is network
// reachable, and whether unsigned registry entries are being served -- are
// warnings, and a warning buried as a field of an info line is a warning
// nobody greps for.
func (s startupSummary) log(logger *slog.Logger) {
	connected, failed := s.UpstreamsRegistered-len(s.UpstreamsFailed), len(s.UpstreamsFailed)
	if s.UpstreamsRegistered < 0 {
		// Both unknown, for the same reason: UpstreamsFailed is filled in
		// from the registry read that did not return, so a nil slice here
		// means "not read", never "none failed". Printing len(nil) as 0
		// was an affirmative claim that every registered upstream came up,
		// made beside a registered count that admits it counted nothing --
		// the loudest possible version of this project's defect class, in
		// the one line an operator reads after a restart.
		connected, failed = -1, -1
	}
	logger.Info("mcp-gateway: serving",
		slog.String("listen", s.Addr),
		slog.Int("upstreams_registered", s.UpstreamsRegistered),
		slog.Int("upstreams_connected", connected),
		slog.Int("upstreams_failed", failed),
		slog.Int("tools_discovered", s.ToolsDiscovered),
		slog.Int("tools_servable", s.ToolsServable),
		slog.Bool("require_signed", s.RequireSigned),
		slog.Int("trusted_keys", s.TrustedKeys),
	)

	if s.UpstreamsRegistered < 0 || s.ToolsDiscovered < 0 {
		// Said once, and said as a warning, because every diagnostic below
		// that depends on those reads is silent rather than reassuring: no
		// failed-upstream line, no `role reach`, no dead-role warning, no
		// unregistered-grant warning. Without this line their absence
		// reads as "nothing to report".
		logger.Warn("mcp-gateway: the startup summary could not be built -- a -1 above is UNKNOWN, not zero, and the upstream, role-reach and grant checks below did not run; `mcp-gateway upstream list` and `tool list` are the way to see what is actually registered",
			slog.Bool("registry_read", s.UpstreamsRegistered >= 0),
			slog.Bool("quarantine_read", s.ToolsDiscovered >= 0),
		)
	}

	if len(s.UpstreamsFailed) > 0 {
		logger.Error("mcp-gateway: some upstreams did not come up; the rest are being served",
			slog.Any("upstreams", s.UpstreamsFailed),
			slog.Int("failed", len(s.UpstreamsFailed)),
			slog.Int("of", s.UpstreamsRegistered),
		)
	}
	if !s.Loopback {
		logger.Warn("mcp-gateway: listening on a NON-LOOPBACK address -- this process is reachable from the network, and it holds every backend credential",
			slog.String("listen", s.Addr))
	}
	if s.RequireSigned {
		logger.Info("mcp-gateway: require_signed=true -- a registry entry without a valid signature is refused",
			slog.Int("trusted_keys", s.TrustedKeys))
	} else {
		logger.Warn("mcp-gateway: require_signed=false -- a registry entry with NO signature is accepted and served (ADR-0006 declared debt); an INVALID signature is always refused regardless",
			slog.Int("trusted_keys", s.TrustedKeys))
	}
	if s.SIEMChain != "" {
		// CORRECTION, 24 Sep 2026. This line said the expected value was
		// "the newest hash Graylog holds for this chain" -- the rule the
		// 12 Sep correction in runAuditVerify removed as wrong half the time
		// it matters, still printed here at every boot. It also named one
		// product in a build that ships to any SIEM.
		logger.Info("mcp-gateway: audit records are also emitted as JSONL for the SIEM (ADR-0017); a shipper must forward this file, and `audit -verify -expect-head` takes its expected value from your SIEM: among this chain's lines, the hash that is no other line's prev_hash (not the newest line; see `mcp-gateway audit -h`)",
			slog.String("chain", s.SIEMChain),
			slog.String("path", s.SIEMPath),
		)
	} else {
		// Info, not Warn: no sink is the documented default and the shape
		// every deployment had before ADR-0017. What it costs is stated
		// anyway, because the thing it costs -- the only detection of a
		// rewritten trail there is -- is invisible precisely when it
		// matters.
		logger.Info("mcp-gateway: no audit.siem sink configured, so the trail stays in SQLite only, where a truncated tail verifies and so does an edit whose hashes were recomputed (ADR-0015 item 6 and its 11 Sep 2026 correction); set audit.siem.path and audit.siem.chain to anchor the chain head outside this host")
	}
	if s.ToolsDiscovered > 0 && s.ToolsServable == 0 {
		logger.Warn("mcp-gateway: no discovered tool is approved in Tool Quarantine, so every analyst will see an empty tool list until an operator approves one",
			slog.Int("awaiting_approval", s.ToolsDiscovered))
	}

	if len(s.Roles) > 0 {
		// One line for all of them: with two to four roles this is a
		// sentence, and a line per role would push the warning below off
		// the top of a small terminal.
		parts := make([]string, 0, len(s.Roles))
		var dead []string
		for _, r := range s.Roles {
			part := fmt.Sprintf("%s %d/%d", r.Name, r.Observed, r.Granted)
			if len(r.Wildcards) > 0 {
				// Appended rather than folded into the denominator: a
				// wildcard has no finite granted count, and inventing one
				// would report a snapshot as though it were the grant.
				part += "+" + strings.Join(r.Wildcards, "+")
			}
			parts = append(parts, part)
			// Only a role that asks for tools and reaches none. A role
			// granting nothing on purpose (config.example.toml ships one,
			// for someone who may authenticate but may not act) is a
			// documented shape, and warning about it is how a warning
			// stops being read. A wildcard counts as asking: `threatintel
			// = ["*"]` reaching nothing is the loudest version of this.
			if r.Observed == 0 && (r.Granted > 0 || len(r.Wildcards) > 0) {
				dead = append(dead, r.Name)
			}
		}
		logger.Info("mcp-gateway: role reach (observed/granted tools per role; observed counts tools seen this boot, approved or not; a `backend:*` suffix is a wildcard grant, which has no finite granted count)",
			slog.String("roles", strings.Join(parts, ", ")))
		if len(dead) > 0 && s.ToolsDiscovered > 0 {
			// Suppressed when nothing was observed at all: with no
			// upstream up, every role reaches nothing and the line above
			// about failed upstreams is the real news.
			logger.Warn("mcp-gateway: a role grants tools that match nothing this gateway observed, so it authorizes nothing -- check the names against `mcp-gateway tool list` (in `tools` matching is exact and namespaced, with no wildcard)",
				slog.Any("roles", dead))
		}
	}

	if len(s.SharedCredentials) > 0 {
		pairs := make([]string, 0, len(s.SharedCredentials))
		for _, c := range s.SharedCredentials {
			pairs = append(pairs, c.VarName+" -> "+strings.Join(c.Upstreams, "+"))
		}
		logger.Warn("mcp-gateway: more than one upstream declares the same credential variable, and the vault "+
			"is keyed by variable name alone -- they receive the SAME value, which is correct for a shared "+
			"fixture and wrong for two backends that each need their own (GAB-32)",
			slog.String("shared", strings.Join(pairs, ", ")))
	}
	if len(s.EmptyGrants) > 0 {
		pairs := make([]string, 0, len(s.EmptyGrants))
		for _, g := range s.EmptyGrants {
			pairs = append(pairs, g.Role+" -> "+g.Backend)
		}
		logger.Warn("mcp-gateway: a role grants a backend an EMPTY tool list, which is legal and reaches nothing -- "+
			"working as written if that is staging; a missing list if it was meant to grant something",
			slog.String("grants", strings.Join(pairs, ", ")))
	}
	if len(s.UnregisteredGrants) > 0 {
		// One line for every pair, and deliberately NOT fatal. Writing a
		// grant before registering the backend it is for is the normal
		// order of work, and a gateway that refused to start because one
		// upstream had been deregistered would be an outage manufactured by
		// a diagnostic.
		pairs := make([]string, 0, len(s.UnregisteredGrants))
		for _, g := range s.UnregisteredGrants {
			pairs = append(pairs, g.Role+" -> "+g.Backend)
		}
		logger.Warn("mcp-gateway: a role grants a backend this gateway has no upstream registered for, so it authorizes nothing -- register it (`mcp-gateway upstream register`) or drop the grant; the file reads as a permission and applies none",
			slog.Any("grants", pairs),
			slog.Int("count", len(pairs)),
		)
	}
}

// bootTools is what the Tool Quarantine holds for this boot: the counts the
// summary reports, and the namespaced names the roles are resolved against.
//
// Names carries every tool observed this boot, servable or not, because the
// question it answers is whether a role's tool names refer to anything real
// -- see roleReach.Observed.
type bootTools struct {
	Discovered int
	Servable   int
	Names      map[string]bool
}

// countTools reports how many tools this boot's Connect observed, how many
// of those are servable, and what they are called.
//
// "This boot" is decided by UpdatedAt: gateway.Connect hands every tool of
// every upstream it brought up to quarantine.Store.Observe, and
// quarantine.Tool.Observed advances UpdatedAt on every observation,
// including the no-op one for an unchanged approved tool. Rows left over
// from an upstream that has since been deregistered, or from one that did
// not come up this time, are therefore older than startedAt and are not
// counted -- which is the whole point, since counting them would tell an
// operator that tools are being served when they are not.
//
// Servability is read through Tool.Usable and never from Status: that is
// the single gate ADR-0007 rule 3 requires, and a second opinion here
// would be a second implementation of it, free to drift from the one the
// gateway enforces.
func countTools(ctx context.Context, quar quarantine.Store, startedAt time.Time) (bootTools, error) {
	tools, err := quar.List(ctx, "")
	if err != nil {
		return bootTools{}, err
	}
	boot := bootTools{Names: map[string]bool{}}
	for _, t := range tools {
		if t.UpdatedAt.Before(startedAt) {
			continue
		}
		boot.Discovered++
		boot.Names[gateway.Namespaced(t.ServerName, t.ToolName)] = true
		if t.Usable() {
			boot.Servable++
		}
	}
	return boot, nil
}

// failedUpstreams names the registered upstreams that Connect reported a
// failure for.
//
// It reads the names out of the error text rather than from a structured
// result because there is no structured result: Connect returns a joined
// error, and every element it can produce wraps
// gateway.ErrUpstreamUnavailable and names its entry with %q -- refused
// signature, unresolvable credential, failed dial, failed tool listing,
// unrecordable observation, colliding tool name. Matching registered names
// against that text is therefore exact for the names, at the cost of one
// deliberate over-report: a *per-tool* failure (a colliding name, an
// unusable input schema) also names its upstream, so an upstream that came
// up and lost one tool is counted here as failed. Over-reporting is the
// right side to err on -- it points an operator at a backend that really
// did have a startup problem.
func failedUpstreams(entries []registry.UpstreamServer, connErr error) []string {
	if connErr == nil || len(entries) == 0 {
		return nil
	}
	msg := connErr.Error()
	var failed []string
	for _, entry := range entries {
		if strings.Contains(msg, strconv.Quote(entry.Name)) {
			failed = append(failed, entry.Name)
		}
	}
	return failed
}

// The loopback rule (ADR-0011 item 1) used to live here, as
// requireLoopbackBind and isLoopbackAddr. It moved to
// config.RequireLoopbackBind and config.IsLoopbackAddr: the set of
// acceptable listen addresses is part of the configuration contract, and
// while the predicate lived only in this file, `listen = "0.0.0.0:9443"`
// passed config.Validate, worked in every operator subcommand, and killed
// serve at the next restart -- the fourth instance of the GAB-30 shape.
// Read that function for the reasoning; this file only applies it.
