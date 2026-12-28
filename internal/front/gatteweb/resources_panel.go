package gatteweb

// Per-backend resource accounting (design/adr/0072) as the server-detail panel
// at DetailPanel Order 50, after Maintenance's 40. It is read-only: the sample
// rides on the backend's UpstreamDetail (d.Resources), written by the serve
// process, so the panel makes no call of its own and draws no form. A backend
// Gatte does not run as a container has no container to measure and reports
// "n/a (not Gatte-run)". The panel draws nothing unless the backend lists
// FeatureBackendResources, so where there is no podman nothing is drawn.

import (
	"html/template"
	"net/http"
	"strconv"
	"time"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
	"github.com/bunnyiesart/Gatte/pkg/frontkit"
)

// resourcesPanelData is the view-model ui/panel_resources.html expects: the raw
// ResourceUsage numbers formatted into strings (CPU in cores, memory and disk in
// binary units), so the template only prints. Managed is a fact about the
// transport, Running a fact about the last sample.
type resourcesPanelData struct {
	Managed   bool
	DialedAs  string
	ReadErr   string
	Running   bool
	StateNote string
	At        *time.Time
	CPU       resCPU
	Mem       resMem
	Disk      resDisk
}

type resCPU struct {
	Cores   string
	Percent string
	// HasMeter is set when a share was measured, so the panel draws a bar. The
	// bar's max is the display convention of one core = 100% (there is no --cpus
	// ceiling on the contract), so MeterValue is the raw percent and a value
	// above 100 simply fills the bar.
	HasMeter   bool
	MeterValue string
}

type resMem struct {
	Used    string
	Limit   string
	Percent string
	AtLimit bool
	// HasMeter is set when both the used bytes and a non-zero limit were
	// measured, so the bar is honest: MeterValue is used bytes against MeterMax,
	// the real --memory ceiling. MeterLow/MeterHigh mark the 60% and 85% bands.
	HasMeter   bool
	MeterValue string
	MeterMax   string
	MeterLow   string
	MeterHigh  string
}

type resDisk struct {
	Total    string
	Image    string
	Writable string
	Volumes  []resVolume
}

type resVolume struct {
	Name string
	Size string
}

// resourcesPanel draws the resource usage of one backend, or nothing when the
// backend does not list FeatureBackendResources. The sample is already on the
// detail (d.Resources), attached by the backend the same way health is; when the
// read failed the backend leaves it nil (manage.go), which for a container
// backend the panel surfaces as a read error rather than as "n/a".
func (f *Front) resourcesPanel(r *http.Request, d adminapi.UpstreamDetail) (template.HTML, error) {
	if !f.feature(r.Context(), adminapi.FeatureBackendResources) {
		return "", nil
	}
	vm := resourcesPanelData{DialedAs: dialedAs(d.Transport)}
	res := d.Resources
	container := d.Transport == adminapi.UpstreamTransportOCI
	switch {
	case res == nil && container:
		// Feature on and this is a container backend, but the serve process left
		// no readable sample (the backend logs and leaves Resources nil, like
		// health). Say so rather than claim the backend is not Gatte-run.
		vm.Managed = true
		vm.ReadErr = "the last resource sample could not be read."
	case res == nil, !res.Managed:
		// No sample and not a container, or a sample that marks the backend as one
		// Gatte does not run: there is no container to measure.
		vm.Managed = false
	case !res.Measured:
		// A container backend with no sample this round: it was not up, so there is
		// nothing to measure. This build does not measure idle disk.
		vm.Managed = true
		vm.Disk = resDisk{Total: "n/a", Image: "n/a", Writable: "n/a"}
		// Carry the serve-not-reporting note so the panel does not tell the
		// operator to reconnect a backend that may be connected and running. The
		// genuine not-running note keeps the generic "not connected" caption.
		if res.Note != "" && res.Note != adminapi.ResourceNoteNotRunning {
			vm.StateNote = res.Note
		}
	default:
		vm.Managed = true
		vm.Running = true
		vm.At = res.ObservedAt
		vm.CPU = cpuView(res)
		vm.Mem = memView(res)
		vm.Disk = diskView(res)
	}
	return f.renderFragment("panel_resources.html", vm)
}

// dialedAs names how a non-container backend is reached, for the "n/a" line. A
// transport the console does not name is shown as it came.
func dialedAs(transport string) string {
	switch transport {
	case adminapi.UpstreamTransportRemote:
		return "a Remote MCP"
	case adminapi.UpstreamTransportHTTP, "":
		return "a REST API"
	default:
		return frontkit.VisibleText(transport)
	}
}

// cpuView formats the CPU share. podman reports 100% as one core
// (design/adr/0072 §2), so cores is the percent over 100. The console does not
// carry the --cpus ceiling (it is not on the contract), so the share is shown
// without a limit.
func cpuView(res *adminapi.ResourceUsage) resCPU {
	if res.CPUPercent == nil {
		return resCPU{Cores: "n/a", Percent: "n/a"}
	}
	p := *res.CPUPercent
	return resCPU{
		Cores:      strconv.FormatFloat(p/100, 'f', 2, 64),
		Percent:    trimFloat(p) + "%",
		HasMeter:   true,
		MeterValue: strconv.FormatFloat(p, 'f', 1, 64),
	}
}

// memView formats used against the --memory ceiling. The ceiling is the
// operator's [oci] value (design/adr/0072 §2); binary units make "512 MiB" read
// the same as a "512m" --memory. A zero or absent ceiling renders "used / -".
func memView(res *adminapi.ResourceUsage) resMem {
	m := resMem{Used: "n/a", Limit: "-"}
	if res.MemUsedBytes != nil {
		m.Used = humanBytes(*res.MemUsedBytes)
	}
	if res.MemLimitBytes == nil || *res.MemLimitBytes == 0 {
		return m
	}
	limit := *res.MemLimitBytes
	m.Limit = humanBytes(limit)
	if res.MemUsedBytes != nil {
		used := *res.MemUsedBytes
		m.AtLimit = used >= limit
		m.Percent = percent(used, limit)
		m.HasMeter = true
		m.MeterValue = strconv.FormatUint(used, 10)
		m.MeterMax = strconv.FormatUint(limit, 10)
		m.MeterLow = strconv.FormatUint(limit*3/5, 10)   // 60%
		m.MeterHigh = strconv.FormatUint(limit*17/20, 10) // 85%
	}
	return m
}

// diskView formats the image, writable layer and total on the host. Volumes are
// empty this build (the wrapper mounts only --tmpfs, design/adr/0072 §2).
func diskView(res *adminapi.ResourceUsage) resDisk {
	d := resDisk{Total: "n/a", Image: "n/a", Writable: "n/a"}
	if res.DiskTotalBytes != nil {
		d.Total = humanBytes(*res.DiskTotalBytes)
	}
	if res.ImageBytes != nil {
		d.Image = humanBytes(*res.ImageBytes)
	}
	if res.RWBytes != nil {
		d.Writable = humanBytes(*res.RWBytes)
	}
	return d
}

// humanBytes prints a byte count in binary units (MiB = 1024^2) with at most one
// decimal, trimming a trailing ".0", so a 512 MiB ceiling reads "512 MiB". Below
// a kibibyte it prints bare bytes.
func humanBytes(n uint64) string {
	const (
		kib = 1 << 10
		mib = 1 << 20
		gib = 1 << 30
	)
	switch {
	case n >= gib:
		return trimFloat(float64(n)/gib) + " GiB"
	case n >= mib:
		return trimFloat(float64(n)/mib) + " MiB"
	case n >= kib:
		return trimFloat(float64(n)/kib) + " KiB"
	default:
		return strconv.FormatUint(n, 10) + " B"
	}
}

// percent is used/limit as a whole-ish percent, "35%".
func percent(used, limit uint64) string {
	if limit == 0 {
		return ""
	}
	return trimFloat(float64(used)/float64(limit)*100) + "%"
}

// trimFloat formats a value with one decimal, then drops a trailing ".0" so
// whole values read without it.
func trimFloat(v float64) string {
	s := strconv.FormatFloat(v, 'f', 1, 64)
	if len(s) > 2 && s[len(s)-2:] == ".0" {
		s = s[:len(s)-2]
	}
	return s
}
