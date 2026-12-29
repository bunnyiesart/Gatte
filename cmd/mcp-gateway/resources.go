package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/bunnyiesart/Gatte/internal/registry"
	resourcesqlite "github.com/bunnyiesart/Gatte/internal/resource/sqlite"
	"github.com/bunnyiesart/Gatte/internal/visible"
)

// resourceMeasureTimeout bounds one round's whole resource measurement. It
// shells to podman once or twice per live container, off the request path on
// the maintenance tick, so it is given room without ever being allowed to
// stall the loop: a reader that cannot finish in this budget has answered
// that this round's sample is unavailable.
const resourceMeasureTimeout = 30 * time.Second

// measureResources reads the host for the live managed containers and
// persists the sample, once per round (design/adr/0072 §2). It runs after the
// fleet and its health are settled, so the targets are the containers that
// came out of this round's reconcile.
//
// It is a no-op where there is no podman -- both ports are nil on the
// published image and on a host without a runtime -- so the feature simply
// does not exist there rather than failing. Every failure is logged and none
// is fatal: a measurement that cannot be taken leaves the previous sample
// standing, exactly the heartbeat discipline of design/adr/0021.
func (s *serveStack) measureResources(ctx context.Context, logger *slog.Logger) {
	if s.resources == nil || s.resourceState == nil {
		return
	}
	targets := s.gateway.ResourceTargets()
	if len(targets) == 0 {
		// No managed container is up. Write the empty set so a backend that
		// went down loses its stale row, the same way the sqlite store drops
		// a backend absent from the write.
		if err := s.resourceState.WriteUsage(ctx, nil); err != nil {
			logger.Error("mcp-gateway: could not clear backend resource usage", slog.String("detail", err.Error()))
		}
		return
	}

	mctx, cancel := context.WithTimeout(ctx, resourceMeasureTimeout)
	defer cancel()
	usage, err := s.resources.Measure(mctx, targets)
	if err != nil {
		// No container could be measured at all (podman not answering). Never
		// fatal: log it and leave the last sample standing for the console.
		logger.Error("mcp-gateway: backend resource usage could not be measured this round; the last sample stands",
			slog.String("detail", err.Error()))
		return
	}

	// The --memory ceiling is the operator's [oci] value, stamped here rather
	// than re-read from the runtime (design/adr/0072 §2): one section applies
	// to every container, so every measured sample gets the same ceiling. A
	// placeholder row (Measured false) keeps a zero ceiling -- there is no
	// live container to hold against it.
	if s.resourceMemLimit > 0 {
		for i := range usage {
			if usage[i].Measured {
				usage[i].MemLimitBytes = s.resourceMemLimit
			}
		}
	}

	if err := s.resourceState.WriteUsage(ctx, usage); err != nil {
		logger.Error("mcp-gateway: could not persist backend resource usage", slog.String("detail", err.Error()))
	}

	// The short history ride-along (design/adr/0073 §3): append this round's
	// measured samples and prune in one transaction, right after the last
	// sample is written. A separate transaction from WriteUsage so one failing
	// never aborts the other, and non-fatal in the same way -- a history write
	// that fails leaves the last sample and the previous history standing. It is
	// a local write on the same maintenance tick, with no new goroutine.
	if err := s.resourceState.AppendHistory(ctx, usage); err != nil {
		logger.Error("mcp-gateway: could not append backend resource history", slog.String("detail", err.Error()))
	}
}

// Operator Console -- the "resources" subcommand: the per-managed-backend
// resource accounting of design/adr/0072. It is the "observe" pillar's
// resource half -- which backend is eating the box.
//
// `resources list` reads LOCALLY, with no running gateway, exactly as `hold
// list` and `quota usage` do: the registry for each backend's transport, and
// the backend_resources table for the last sample serve wrote. It joins the
// two per backend and never reaches an admin API. The sample is written by
// serve's maintenance tick (measureResources above), so a gateway that is not
// serving shows the last sample it took, or none.
//
// A backend Gatte does not run as a container (a remote MCP by URL, a
// REST/http entry) has no container to measure and is surfaced as "n/a (not
// Gatte-run)" from its transport alone. A container backend that was not up at
// the sample, or ran on a host without podman so no sample was ever written,
// shows "not running".

// resources returns the resource-state store, wired to SQLite. The concrete
// adapter, like e.holds(): `resources list` reads it directly (design/adr/0072),
// with no serving process.
func (e *opEnv) resources() *resourcesqlite.Store { return resourcesqlite.New(e.db) }

// cmdResources implements "mcp-gateway resources": show each backend's last
// CPU, memory and disk sample. "list" is the only subcommand and the default,
// so bare flags (-json, -config) run it.
func cmdResources(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help", "help":
			resourcesUsageText(stdout)
			return exitOK
		case "list":
			return resourcesList(args[1:], stdout, stderr)
		}
		// A leading word that is not a flag and not "list" is a misspelled
		// subcommand, not a stray flag for the default list.
		if !strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(stderr, "unknown \"resources\" subcommand %q\n\n", args[0])
			resourcesUsageText(stderr)
			return exitCannotRun
		}
	}
	// Default: list, with any flags passed straight through.
	return resourcesList(args, stdout, stderr)
}

func resourcesUsageText(w io.Writer) {
	fmt.Fprint(w, `Usage:
  mcp-gateway resources list [-config FILE] [-json]

Shows the last resource sample the gateway took of each managed backend: CPU
share, memory used against its --memory ceiling, and the backend's on-disk
footprint (image + writable layer + any named volume).

Only a backend Gatte runs as a container (transport oci) has usage. A backend
reached by URL (a remote MCP, a REST/http entry) is not run here and shows
"n/a (not Gatte-run)". A container backend that was down at the sample, or ran
on a host with no container runtime so nothing was ever measured, shows "not
running".

The sample is taken on serve's maintenance tick and read here from the
database, so these are the last numbers serve wrote -- not a live reading.

Exit codes: 0 ok, 1 ran and found a problem (no backend to show, or the store
is unwell), 2 could not run.
`)
}

// resourcesJSON is the -json shape of one backend's last sample. Managed is a
// fact about the transport; the numeric fields are pointers so an unmeasured
// backend omits them rather than reporting a misleading zero, exactly as
// adminapi.ResourceUsage does.
type resourcesJSON struct {
	Backend        string     `json:"backend"`
	Transport      string     `json:"transport"`
	Managed        bool       `json:"managed"`
	Measured       bool       `json:"measured"`
	Note           string     `json:"note,omitempty"`
	CPUPercent     *float64   `json:"cpu_percent,omitempty"`
	MemUsedBytes   *uint64    `json:"mem_used_bytes,omitempty"`
	MemLimitBytes  *uint64    `json:"mem_limit_bytes,omitempty"`
	ImageBytes     *uint64    `json:"image_bytes,omitempty"`
	RWBytes        *uint64    `json:"rw_bytes,omitempty"`
	VolumeBytes    *uint64    `json:"volume_bytes,omitempty"`
	DiskTotalBytes *uint64    `json:"disk_total_bytes,omitempty"`
	ObservedAt     *time.Time `json:"observed_at,omitempty"`
}

func resourcesList(args []string, stdout, stderr io.Writer) int {
	fs, configPath := opFlagSet("resources list", stderr)
	asJSON := fs.Bool("json", false, "print JSON instead of an aligned table")
	if code, ok := opParse(fs, args, stdout, stderr, resourcesUsageText); !ok {
		return code
	}
	if !opNoArgs(fs, stderr, resourcesUsageText) {
		return exitCannotRun
	}
	return opRun(*configPath, stdout, stderr, func(e *opEnv) int {
		return runResourcesList(e, *asJSON)
	})
}

func runResourcesList(e *opEnv, asJSON bool) int {
	// The registry, for each backend's name and transport: whether it is one
	// Gatte runs as a container at all is a fact about the transport, read
	// here, not inferred from the presence of a sample.
	entries, err := e.upstreams().List(e.ctx())
	if err != nil {
		fmt.Fprintf(e.stderr, "registry: %v\n", err)
		return exitCannotRun
	}
	// The samples serve last wrote, keyed by backend. An empty, non-nil map
	// means serve has measured nothing yet, which is not an error.
	samples, err := e.resources().Usage(e.ctx())
	if err != nil {
		fmt.Fprintf(e.stderr, "backend resources: %v\n", err)
		return exitCannotRun
	}

	// By name, so the table is stable between runs regardless of the registry's
	// storage order.
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })

	if asJSON {
		out := make([]resourcesJSON, 0, len(entries))
		for _, entry := range entries {
			row := resourcesJSON{Backend: entry.Name, Transport: string(entry.Transport)}
			if entry.Transport == registry.TransportOCI {
				row.Managed = true
				sample, ok := samples[entry.Name]
				switch {
				case ok && sample.Measured:
					row.Measured = true
					cpu := sample.CPUPercent
					memUsed, memLimit := sample.MemUsedBytes, sample.MemLimitBytes
					image, rw, volume := sample.ImageBytes, sample.RWBytes, sample.VolumeBytes
					disk := sample.DiskTotalBytes()
					observed := sample.ObservedAt
					row.CPUPercent = &cpu
					row.MemUsedBytes = &memUsed
					row.MemLimitBytes = &memLimit
					row.ImageBytes = &image
					row.RWBytes = &rw
					row.VolumeBytes = &volume
					row.DiskTotalBytes = &disk
					row.ObservedAt = &observed
				case ok && sample.Note != "":
					row.Note = sample.Note
				default:
					row.Note = resourcesNotRunning
				}
			} else {
				row.Note = resourcesNotManaged
			}
			out = append(out, row)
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
		fmt.Fprintln(e.stdout, "No backend is registered, so there is nothing to measure.")
		return exitProblem
	}

	tw := opTable(e.stdout)
	fmt.Fprintln(tw, "BACKEND\tTRANSPORT\tCPU%\tMEM\tDISK")
	for _, entry := range entries {
		// The backend name is an operator's own registry entry, but escape it
		// as the other list commands do: one rule, no exceptions.
		name := visible.Escape(entry.Name)
		transport := string(entry.Transport)
		if entry.Transport != registry.TransportOCI {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", name, transport, "-", resourcesNotManaged, "-")
			continue
		}
		sample, ok := samples[entry.Name]
		if !ok || !sample.Measured {
			state := resourcesNotRunning
			if ok && sample.Note != "" {
				state = sample.Note
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", name, transport, "-", state, "-")
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%.1f\t%s\t%s\n",
			name, transport, sample.CPUPercent,
			resourcesMem(sample.MemUsedBytes, sample.MemLimitBytes),
			opHumanBytes(sample.DiskTotalBytes()))
	}
	if !opFlushTable(tw, e.stderr) {
		return exitProblem
	}

	fmt.Fprintf(e.stdout, "\n%d %s. CPU%% is the share of one core (100.0 is a full core); MEM is used\nagainst the [oci] --memory ceiling; DISK is image + writable layer + volumes.\nThese are the last sample serve wrote, not a live reading, and a backend Gatte\ndoes not run as a container has no usage to show.\n",
		len(entries), opPlural(len(entries), "backend", "backends"))
	return exitOK
}

// The short status phrases, shared by the table and the JSON Note so an
// operator and a script read the same words.
const (
	resourcesNotManaged = "n/a (not Gatte-run)"
	resourcesNotRunning = "not running"
)

// resourcesMem renders "used / limit", or "used / -" when no ceiling was read
// (a measured sample taken before any [oci] --memory was set).
func resourcesMem(used, limit uint64) string {
	if limit == 0 {
		return opHumanBytes(used) + " / -"
	}
	return opHumanBytes(used) + " / " + opHumanBytes(limit)
}

// opHumanBytes renders a byte count in binary units an operator reads at a
// glance: B, KiB, MiB, GiB, TiB. One decimal from MiB up, none below.
func opHumanBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit && exp < 3; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGT"[exp])
}
