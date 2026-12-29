package gatteweb

// Per-backend resource accounting on the servers LIST (design/adr/0072): the
// same last sample the detail panel shows, reduced to the CPU and memory gauges
// so the whole fleet's usage reads at a glance without opening each backend. The
// sample already rides on each adminapi.Upstream (attached by ListUpstreams the
// same way health is), so this makes no call of its own.

import "github.com/bunnyiesart/Gatte/pkg/adminapi"

// resourcesCell is the compact per-row view. Managed mirrors the panel: a
// backend Gatte does not run as a container is not Managed and reads "n/a".
// Running is whether the last round measured it; a container that was not up is
// Managed but not Running ("Not running"). A measured one carries the gauges.
type resourcesCell struct {
	Managed bool
	Running bool
	CPU     resCPU
	Mem     resMem
}

// resourcesCellOf reduces one backend's attached sample to the list cell, with
// the same state logic as resourcesPanel. An unreadable sample on a container
// backend is shown as not running here (the detail page carries the precise
// read error); the list stays a glance.
func resourcesCellOf(u adminapi.Upstream) resourcesCell {
	res := u.Resources
	container := u.Transport == adminapi.UpstreamTransportOCI
	switch {
	case res == nil && container:
		return resourcesCell{Managed: true}
	case res == nil, !res.Managed:
		return resourcesCell{}
	case !res.Measured:
		return resourcesCell{Managed: true}
	default:
		return resourcesCell{Managed: true, Running: true, CPU: cpuView(res), Mem: memView(res)}
	}
}
