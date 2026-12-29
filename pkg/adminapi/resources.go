package adminapi

import "time"

// FeatureBackendResources is listed in WhoAmI.Features when the management
// backend reads the per-backend resource samples the serve process writes
// (design/adr/0072), since 1.13.0. A front draws the resource panel only when
// the backend lists it: where there is no podman the serve process writes no
// samples, the feature is absent, and nothing is drawn.
const FeatureBackendResources = "backend_resources"

// ResourceNoteNotRunning is the Note on a managed backend with no sample in the
// last round: its container was not up, so there was nothing to measure
// (design/adr/0072). A front shows its own "not connected" wording for this
// case, so it is the one note a front may replace rather than print verbatim.
const ResourceNoteNotRunning = "Not running: no container was up at the last round, so there is nothing to measure."

// ResourceNoteServeStale is the Note on a sample the serve process is no longer
// keeping current (design/adr/0072): the backend may be connected and running,
// but the last sample is not current, so the numbers are withheld. A front
// prints this note rather than claiming the backend is not connected.
const ResourceNoteServeStale = "The gateway process is not reporting, so this resource sample is not current."

// ResourceUsage is the last resource sample of one backend, as it rides on
// Upstream (and so on UpstreamDetail), beside Health (design/adr/0072 §3).
//
// Managed is a fact about the TRANSPORT, not a measurement: false means the
// Gatte does not run this backend as a container (a remote MCP by URL, a
// REST/http entry), so there is no container to measure -- the console shows
// "n/a (not Gatte-run)". Managed true with Measured false is a container
// backend that was not up at the sample, or whose runtime could not be read;
// Note says which. The numbers are pointers so "not measured" is the absence
// of a number, not a misleading zero. MemLimitBytes is the operator's [oci]
// --memory ceiling, not something read from the runtime.
type ResourceUsage struct {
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

// DefaultResourceHistoryWindow is the window the history route uses when
// ?window= is omitted.
const DefaultResourceHistoryWindow = "6h"

// ResourceHistoryWindow is one accepted ?window= value: a label and the span
// it covers.
type ResourceHistoryWindow struct {
	Label    string
	Duration time.Duration
}

// ResourceHistoryWindows is the CLOSED set of ?window= values the history route
// accepts (design/adr/0073 §4), each capped at the retention the serve process
// keeps. A value outside the set is refused rather than clamped, so a client
// cannot ask for an unbounded span.
var ResourceHistoryWindows = []ResourceHistoryWindow{
	{Label: "1h", Duration: time.Hour},
	{Label: "6h", Duration: 6 * time.Hour},
	{Label: "24h", Duration: 24 * time.Hour},
	{Label: "7d", Duration: 7 * 24 * time.Hour},
}

// LookupResourceHistoryWindow resolves a ?window= label to its duration. An
// empty label resolves to DefaultResourceHistoryWindow; ok is false for any
// label outside the closed set.
func LookupResourceHistoryWindow(label string) (time.Duration, bool) {
	if label == "" {
		label = DefaultResourceHistoryWindow
	}
	for _, w := range ResourceHistoryWindows {
		if w.Label == label {
			return w.Duration, true
		}
	}
	return 0, false
}

// ResourceHistory is the short per-backend sample history for the console's
// sparkline (design/adr/0073 §4), returned by GET
// /v1/upstreams/{name}/resources/history. Points are oldest first. An empty
// Points means no sample fell in the window (a new or idle backend, or no
// podman), and the console draws no sparkline rather than an empty box.
type ResourceHistory struct {
	Backend string                 `json:"backend"`
	Window  string                 `json:"window"`
	Points  []ResourceHistoryPoint `json:"points"`
}

// ResourceHistoryPoint is one measured sample. Network and block-IO are
// cumulative byte counters since the container started (best-effort, omitted
// when the runtime reported none); a rate is the delta between consecutive
// points, and a negative delta is clamped to zero on display.
type ResourceHistoryPoint struct {
	ObservedAt    time.Time `json:"observed_at"`
	CPUPercent    float64   `json:"cpu_percent"`
	MemUsedBytes  uint64    `json:"mem_used_bytes"`
	MemLimitBytes uint64    `json:"mem_limit_bytes,omitempty"`
	RxBytes       uint64    `json:"rx_bytes,omitempty"`
	TxBytes       uint64    `json:"tx_bytes,omitempty"`
	BlkReadBytes  uint64    `json:"blk_read_bytes,omitempty"`
	BlkWriteBytes uint64    `json:"blk_write_bytes,omitempty"`
}
