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

// StateStore is what the serve process writes its samples through, once per
// round. WriteUsage replaces the whole set in one transaction: a backend
// absent from usage loses its row, exactly as a health.Snapshot's Backends
// do, so a deregistered backend does not linger in the console.
type StateStore interface {
	WriteUsage(ctx context.Context, usage []Usage) error
}

// StateReader is what the management backend reads. It is another process and
// cannot see the serve process's memory (design/adr/0041 item 7).
type StateReader interface {
	// Usage returns the last written sample of every managed backend, keyed
	// by backend name. An empty, non-nil map means serve has written nothing
	// yet, which is not an error.
	Usage(ctx context.Context) (map[string]Usage, error)
}
