package admin

import (
	"context"

	"github.com/bunnyiesart/Gatte/internal/resource"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// UpstreamResourceHistory returns the short resource-sample history of one
// backend for the console's sparkline (design/adr/0073 §4). window is a label
// from the closed set adminapi.ResourceHistoryWindows; an empty label uses the
// default. It is read-only and feature-gated: with no resource reader the
// feature is off and the call is refused, exactly as whoami omits the feature.
func (s *Service) UpstreamResourceHistory(ctx context.Context, name, window string) (adminapi.ResourceHistory, error) {
	if s.d.Resources == nil {
		return adminapi.ResourceHistory{}, adminapi.NewError(adminapi.CodeFeatureDisabled,
			"per-backend resource accounting is not available on this gateway (no container runtime)")
	}
	dur, ok := adminapi.LookupResourceHistoryWindow(window)
	if !ok {
		return adminapi.ResourceHistory{}, adminapi.NewError(adminapi.CodeBadRequest,
			"window must be one of 1h, 6h, 24h, 7d").With("field", "window")
	}
	// Capped at the retention the history keeps: a window wider than what is
	// stored can only return what is stored.
	if dur > resource.RetentionWindow {
		dur = resource.RetentionWindow
	}
	effective := window
	if effective == "" {
		effective = adminapi.DefaultResourceHistoryWindow
	}

	since := s.d.Now().Add(-dur)
	samples, err := s.d.Resources.History(ctx, name, since)
	if err != nil {
		return adminapi.ResourceHistory{}, s.storeErr("resource history", err)
	}
	out := adminapi.ResourceHistory{Backend: name, Window: effective, Points: make([]adminapi.ResourceHistoryPoint, 0, len(samples))}
	for _, sm := range samples {
		out.Points = append(out.Points, adminapi.ResourceHistoryPoint{
			ObservedAt:    sm.ObservedAt.UTC(),
			CPUPercent:    sm.CPUPercent,
			MemUsedBytes:  sm.MemUsedBytes,
			MemLimitBytes: sm.MemLimitBytes,
			RxBytes:       sm.RxBytes,
			TxBytes:       sm.TxBytes,
			BlkReadBytes:  sm.BlkReadBytes,
			BlkWriteBytes: sm.BlkWriteBytes,
		})
	}
	return out, nil
}

// Per-backend resource accounting for the fronts (design/adr/0072). The
// management backend is a separate process than serve and cannot see its
// memory, so it reads the last sample serve wrote -- one row per managed
// container -- exactly as it reads health. The decision of whether a backend
// is "managed" at all is the TRANSPORT's, made in the merge (manage.go,
// people.go): serve writes rows only for oci backends, so every row here is a
// container, and resources() marks each Managed. What serve wrote says
// nothing current once serve has stopped reporting, so the sample is then
// marked not measured, the same serve-not-reporting signal health uses.

// notRunningNote is the placeholder note for a managed backend with no sample
// in the last round: it was not up, so its container was not measured. The
// string lives on the contract (adminapi) so a front can tell it apart from the
// serve-stale note.
const notRunningNote = adminapi.ResourceNoteNotRunning

// serveStaleNote is the note for a sample the serve process is no longer
// keeping current. The numbers are withheld rather than shown as live.
const serveStaleNote = adminapi.ResourceNoteServeStale

// ResourcesEnabled reports whether per-backend resource accounting is wired
// (design/adr/0072): whoami lists FeatureBackendResources on it, so a front
// draws the panel only where serve writes samples.
func (s *Service) ResourcesEnabled() bool { return s.d.Resources != nil }

// resources reads the last resource sample of every backend in names and
// returns one *adminapi.ResourceUsage per name that has a row, keyed by name.
// Each is Managed (serve writes rows only for containers); the merge decides
// the non-container "n/a" case from the transport. An error names the part
// that could not be read, mirroring health().
func (s *Service) resources(ctx context.Context, names []string) (map[string]*adminapi.ResourceUsage, string, error) {
	rows, err := s.d.Resources.Usage(ctx)
	if err != nil {
		return nil, "resources", err
	}
	// The same serve-not-reporting signal health() derives: a sample serve is
	// no longer keeping current must not be shown as live.
	serveRunning := true
	if s.d.Health != nil {
		st, found, err := s.d.Health.Serve(ctx)
		if err != nil {
			return nil, "health", err
		}
		serveRunning = serveState(st, found, s.d.Now(), s.d.ServeGrace).State == adminapi.ServeRunning
	}
	out := make(map[string]*adminapi.ResourceUsage, len(names))
	for _, name := range names {
		u, ok := rows[name]
		if !ok {
			continue
		}
		r := toAPIResource(u, serveRunning)
		out[name] = &r
	}
	return out, "", nil
}

// toAPIResource maps one measured sample onto the contract. Managed is always
// true -- serve writes rows only for managed containers. When serve is not
// reporting the numbers are withheld and the sample is marked not measured.
func toAPIResource(u resource.Usage, serveRunning bool) adminapi.ResourceUsage {
	out := adminapi.ResourceUsage{Managed: true, Note: u.Note}
	if !serveRunning {
		out.Measured = false
		out.Note = serveStaleNote
		return out
	}
	out.Measured = u.Measured
	if !u.Measured {
		if out.Note == "" {
			out.Note = notRunningNote
		}
		return out
	}
	cpu := u.CPUPercent
	out.CPUPercent = &cpu
	memUsed, memLimit := u.MemUsedBytes, u.MemLimitBytes
	out.MemUsedBytes = &memUsed
	if memLimit > 0 {
		out.MemLimitBytes = &memLimit
	}
	image, rw, volume := u.ImageBytes, u.RWBytes, u.VolumeBytes
	out.ImageBytes = &image
	out.RWBytes = &rw
	out.VolumeBytes = &volume
	total := u.DiskTotalBytes()
	out.DiskTotalBytes = &total
	if !u.ObservedAt.IsZero() {
		t := u.ObservedAt.UTC()
		out.ObservedAt = &t
	}
	return out
}

// managedResourcePlaceholder is the resource view of an oci backend that has
// no sample this round: managed, but not running, so nothing to measure.
func managedResourcePlaceholder() *adminapi.ResourceUsage {
	return &adminapi.ResourceUsage{Managed: true, Measured: false, Note: notRunningNote}
}

// notGatteRunResource is the resource view of a backend the Gatte does not run
// as a container (remote, http, stdio): there is no container to measure.
func notGatteRunResource() *adminapi.ResourceUsage {
	return &adminapi.ResourceUsage{Managed: false}
}

// attachResources fills u.Resources from the sample map by the entry's
// transport: an oci backend gets its measured sample or the not-running
// placeholder; any other transport gets the not-Gatte-run marker. It is the
// one place the transport decides "managed", shared by GetUpstream and
// Upstreams. by is nil-safe (no sample map → every oci backend not running).
func attachResources(u *adminapi.Upstream, by map[string]*adminapi.ResourceUsage) {
	if u.Transport == adminapi.UpstreamTransportOCI {
		if r := by[u.Name]; r != nil {
			u.Resources = r
			return
		}
		u.Resources = managedResourcePlaceholder()
		return
	}
	u.Resources = notGatteRunResource()
}
