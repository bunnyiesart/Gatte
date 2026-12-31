package gatteweb

// Per-backend resource accounting on the servers LIST (design/adr/0072): the
// same last sample the detail panel shows, reduced to the CPU and memory gauges
// so the whole fleet's usage reads at a glance without opening each backend. The
// sample already rides on each adminapi.Upstream (attached by ListUpstreams the
// same way health is), so this makes no call of its own.

import (
	"strconv"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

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

// resourcesTotal is the fleet sum drawn once at the foot of the list, so the
// operator reads the whole fleet's draw without adding the rows by eye
// (design/adr/0072). N is how many backends the sum covers (measured this
// round); a backend Gatte does not run, or one that was not up, contributes
// nothing and is not counted. CPU is summed as a share (podman's 100% = one
// core, so the cores figure is the sum over 100) and has no honest ceiling, so
// it carries no bar. Memory is summed used-against-limit only over backends
// that reported both, so the bar's max is a real sum of --memory ceilings.
type resourcesTotal struct {
	N       int
	HasCPU  bool
	Cores   string
	Percent string
	// CPUMeterValue/Max drive the fleet CPU gauge. The fleet is given a budget
	// of N cores (one core per measured backend), the same one-core reading
	// convention the per-row and per-backend gauges use, so value is the summed
	// percent and max is N*100.
	CPUMeterValue string
	CPUMeterMax   string

	HasMem     bool
	MemUsed    string
	MemLimit   string
	MemPercent string
	AtLimit    bool
	MeterValue string
	MeterMax   string
	MeterLow   string
	MeterHigh  string
}

// resourcesTotalOf sums the measured backends into the foot total. It mirrors
// the per-row inclusion rules: only a container backend with a sample this
// round counts, CPU is added when a share was measured, and memory is added
// only when both used bytes and a non-zero ceiling were measured, so the sum
// and its bar stay consistent with the rows above.
func resourcesTotalOf(ups []adminapi.Upstream) resourcesTotal {
	var t resourcesTotal
	var cpuSum float64
	var memUsed, memLimit uint64
	for _, u := range ups {
		res := u.Resources
		if res == nil || !res.Managed || !res.Measured {
			continue
		}
		t.N++
		if res.CPUPercent != nil {
			cpuSum += *res.CPUPercent
			t.HasCPU = true
		}
		if res.MemUsedBytes != nil && res.MemLimitBytes != nil && *res.MemLimitBytes != 0 {
			memUsed += *res.MemUsedBytes
			memLimit += *res.MemLimitBytes
			t.HasMem = true
		}
	}
	if t.HasCPU {
		t.Cores = strconv.FormatFloat(cpuSum/100, 'f', 2, 64)
		t.Percent = trimFloat(cpuSum) + "%"
		t.CPUMeterValue = trimFloat(cpuSum)
		t.CPUMeterMax = strconv.Itoa(t.N * 100)
	}
	if t.HasMem {
		t.MemUsed = humanBytes(memUsed)
		t.MemLimit = humanBytes(memLimit)
		t.MemPercent = percent(memUsed, memLimit)
		t.AtLimit = memUsed >= memLimit
		t.MeterValue = strconv.FormatUint(memUsed, 10)
		t.MeterMax = strconv.FormatUint(memLimit, 10)
		t.MeterLow = strconv.FormatUint(memLimit*3/5, 10)
		t.MeterHigh = strconv.FormatUint(memLimit*17/20, 10)
	}
	return t
}
