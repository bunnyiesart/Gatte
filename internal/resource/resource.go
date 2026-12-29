// Package resource is the domain of design/adr/0072: what the gateway
// observes about the host resources a managed backend's container is using
// -- CPU, memory against its --memory ceiling, and disk (image + writable
// layer + any named volume) -- so the operator can see which backend is
// eating the box.
//
// It is the "observe" pillar's resource half, and it is modelled on the
// health domain (internal/health): types, validation and ports, and no
// storage. Two processes share it and each holds only the port it needs --
// the serve process READS the host once per round (through a Reader, the real
// adapter shelling to podman / cgroup v2) and WRITES what it saw (through a
// StateStore); the management backend READS what serve wrote (through a
// StateReader), because it is another process and cannot see serve's memory
// (design/adr/0041 item 7, design/adr/0072).
//
// Nothing here reads an upstream's output: every field is a number the
// gateway measured about a container it runs, so the management backend and
// the console can show it without deciding what may leak.
//
// This package does NOT set any limit. The --memory/--cpus/--pids-limit a
// container runs under are the operator's, in [oci], applied by
// internal/gateway/oci (design/adr/0034). This feature reads and displays
// usage against those limits; it never changes them.
package resource

import (
	"context"
	"errors"
	"time"
)

// ErrUnavailable means the resource state could not be read or written. Like
// health.ErrUnavailable it is the one failure the sqlite adapter wraps, so a
// caller can tell "the store is unwell" from "nothing has been measured yet"
// (an empty map, which is not an error).
var ErrUnavailable = errors.New("resource: state unavailable")

// Target names one running managed container to measure. The serve process
// builds it from a live oci connection: the backend's registry name, the
// --name the dial minted (internal/gateway/oci newContainerName), and the
// digest-pinned image the container runs. A backend Gatte does not run as a
// container (remote MCP by URL, an http/REST entry) is never a Target: it has
// no container, and the management backend surfaces it as "n/a (not
// Gatte-run)" from the registry transport alone, without a measurement.
type Target struct {
	// Backend is the registry name. It keys the Usage this Target produces.
	Backend string
	// ContainerName is the live container's --name. It is what the Reader
	// hands podman; the gateway holds it in memory per live connection and it
	// is never persisted on its own.
	ContainerName string
	// Image is the digest-pinned reference the container runs, for the image
	// size. A content address, never a secret (design/adr/0028 §C).
	Image string
}

// Usage is the gateway's last sample of one managed backend's host resource
// use. Byte counts are uint64; a count that could not be read is left zero
// and Measured says the whole sample is a placeholder.
//
// The zero value of Usage for a Target that was not up is a valid "managed
// but not running" row: Measured false, Note saying so.
type Usage struct {
	// Backend is the registry name this sample is about.
	Backend string

	// Measured is true when the container was running and the runtime
	// answered. False means the row is a placeholder for a managed backend
	// that was not up at the tick, or whose runtime could not be read; Note
	// says which, in words an operator can act on, never an upstream's text.
	Measured bool
	Note     string

	// CPUPercent is the container's share of CPU over the sample window, as
	// podman stats reports it: 100.0 is one full core. Meaningful only when
	// Measured.
	CPUPercent float64

	// MemUsedBytes is the current memory charge of the container's cgroup.
	// MemLimitBytes is its --memory ceiling (the operator's [oci] value,
	// design/adr/0034); 0 means no limit was read. Meaningful only when
	// Measured.
	MemUsedBytes  uint64
	MemLimitBytes uint64

	// ImageBytes is the shared, read-only image's size; RWBytes the
	// container's writable layer; VolumeBytes the sum of any named volume it
	// mounts. This build mounts none (the oci wrapper gives only --tmpfs=/tmp,
	// and design/adr/0068 host paths are read-only binds, not volumes), so
	// VolumeBytes is 0 today; the field is here so the shape does not change
	// when a mounted backend lands. Meaningful only when Measured.
	ImageBytes  uint64
	RWBytes     uint64
	VolumeBytes uint64

	// RxBytes/TxBytes are the container's cumulative network bytes received
	// and sent since it started; BlkReadBytes/BlkWriteBytes its cumulative
	// block-IO (design/adr/0073 §3), both parsed from the same podman stats
	// output as CPU and memory. They are best-effort: rootless podman often
	// reports none, which leaves them zero and does NOT make the sample
	// unmeasured -- CPU and memory stand on their own. Being cumulative, a
	// rate is the delta between two samples, and a negative delta (a counter
	// reset on redial or a new container) clamps to zero, never a false spike.
	// Meaningful only when Measured.
	RxBytes       uint64
	TxBytes       uint64
	BlkReadBytes  uint64
	BlkWriteBytes uint64

	// ObservedAt is when the gateway took this sample.
	ObservedAt time.Time
}

// DiskTotalBytes is the backend's whole on-disk footprint: the image, the
// writable layer and any named volume. A derived convenience; the three
// parts are kept separately so the console can show what grows.
func (u Usage) DiskTotalBytes() uint64 {
	return u.ImageBytes + u.RWBytes + u.VolumeBytes
}

// Reader reads host resource usage for running containers. It is the port of
// design/adr/0072 that the host boundary lives behind: the real adapter
// (internal/resource/podman) shells to `podman stats --no-stream` and
// `podman ps --size` / reads cgroup v2; a FakeReader stands in where there
// is no podman -- the preview and the unit tests -- so the tree builds and
// tests green on a host without a container runtime. It reads LOCALLY and is
// called only on serve's maintenance tick, never on the request path, so it
// adds no network client and no scrape surface (design/adr/0021).
type Reader interface {
	// Measure returns one Usage per target, in the same order and keyed by
	// Backend. A target the runtime cannot answer for comes back with
	// Measured false and a Note; the call returns an error only when it could
	// reach no target at all (podman absent, a timeout), so one dead
	// container never hides the rest. ctx bounds the whole measurement.
	Measure(ctx context.Context, targets []Target) ([]Usage, error)
}

// RetentionWindow is the oldest a history sample may be before AppendHistory
// prunes it (design/adr/0073 §2). Seven days: long enough for the widest read
// window the history route offers, short enough that this stays a miniature
// for a sparkline, not the SIEM's long series.
const RetentionWindow = 7 * 24 * time.Hour

// MaxSamplesPerBackend caps how many history rows one backend keeps -- the
// second ceiling AppendHistory enforces in the same transaction as the insert
// (design/adr/0073 §2). It bounds the database file by construction whatever
// the maintenance-tick rate is: at the default five-minute tick a seven-day
// window is about 2016 samples, so this leaves roughly 50% headroom and still
// caps a faster tick's growth hard. The file's worst case is then
// N_backends * MaxSamplesPerBackend rows.
const MaxSamplesPerBackend = 3000

// Sample is one measured point of a backend's resource history
// (design/adr/0073). Only measured samples become points -- a placeholder is
// never one -- so a gap in the sparkline is the truth, not a zero. The network
// and block-IO counts are cumulative since the container started; a reader
// turns them into a rate by the delta between consecutive points.
type Sample struct {
	ObservedAt    time.Time
	CPUPercent    float64
	MemUsedBytes  uint64
	MemLimitBytes uint64
	RxBytes       uint64
	TxBytes       uint64
	BlkReadBytes  uint64
	BlkWriteBytes uint64
}

// StateStore is what the serve process writes its samples through, once per
// round. WriteUsage replaces the whole last-sample set in one transaction: a
// backend absent from usage loses its row, exactly as a health.Snapshot's
// Backends do, so a deregistered backend does not linger in the console.
type StateStore interface {
	WriteUsage(ctx context.Context, usage []Usage) error

	// AppendHistory appends this round's MEASURED samples to the short
	// per-backend history and prunes it in the SAME transaction, by two
	// ceilings applied together (design/adr/0073 §2): age (older than
	// RetentionWindow) and count (more than MaxSamplesPerBackend per backend),
	// so the file's size is bounded by construction, not by a separate job.
	// now is taken from the samples' ObservedAt (the tick's clock), never from
	// time.Now in a render path. A placeholder (Measured false) is not a point
	// and is not appended. Non-fatal at the caller, exactly like WriteUsage.
	AppendHistory(ctx context.Context, usage []Usage) error
}

// StateReader is what the management backend reads. It is another process and
// cannot see the serve process's memory (design/adr/0041 item 7).
type StateReader interface {
	// Usage returns the last written sample of every managed backend, keyed
	// by backend name. An empty, non-nil map means serve has written nothing
	// yet, which is not an error.
	Usage(ctx context.Context) (map[string]Usage, error)

	// History returns backend's measured samples observed at or after since,
	// oldest first, for the console's sparkline (design/adr/0073 §4). since is
	// the window the route resolved, already capped at RetentionWindow. An
	// empty, non-nil slice means no sample fell in the window, not an error.
	History(ctx context.Context, backend string, since time.Time) ([]Sample, error)
}
