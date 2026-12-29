// Package podman is the real host adapter for resource.Reader
// (design/adr/0072): it reads one managed container's CPU and memory with
// `podman stats --no-stream --format json` and its image size with `podman
// image inspect --format {{.Size}}`, locally, shelling out through os/exec.
//
// It compiles anywhere -- the shell-out is the only host dependency -- and
// fails soft where there is no podman: Measure returns an error only when it
// could reach no target at all, so a host without a container runtime (this
// Mac, the published image) makes the whole sample a no-op rather than a
// crash. The parsing of podman's output is what the unit tests exercise,
// against captured fixture JSON, so the tree builds and tests green without
// ever invoking podman. Runtime verification of the real reader is a
// host-only step on a podman box (design/adr/0072 §6).
//
// SECURITY, closed by construction: this package never runs `podman inspect
// <container>` -- that prints the resolved credential in Config.Env. Only
// `stats` and `image inspect` are used, and neither carries env values. This
// mirrors the oci adapter's own rule (internal/gateway/oci, design/adr/0028).
package podman

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bunnyiesart/Gatte/internal/resource"
)

// defaultPodman is how the runtime is named on the command line when New is
// given no path: resolved against the gateway's PATH, like the oci adapter.
const defaultPodman = "podman"

// defaultInheritedEnv is the environment the podman subprocesses inherit.
// Kept equal to the oci adapter's cleanup allowlist (PATH, HOME): podman
// rootless locates its own state through the environment, so a reader that
// saw a different set from the dialer that started the container would read
// a different state directory and find nothing. No credential is on this
// path -- stats and image inspect need none -- so none is passed.
var defaultInheritedEnv = []string{"PATH", "HOME"}

// statsGrace bounds one `podman stats` call, and imageGrace one `image
// inspect`. Both run off the request path, on the maintenance tick, and a
// runtime that cannot answer within a few seconds has already answered that
// this target is not measurable this round.
const (
	statsGrace = 5 * time.Second
	imageGrace = 5 * time.Second
)

// Reader is the real resource.Reader. Safe for concurrent use; the image
// cache is guarded.
type Reader struct {
	podman      string
	inheritEnv  []string
	now         func() time.Time
	mu          sync.Mutex
	imageBytesC map[string]uint64 // keyed by the digest-pinned image reference
}

var _ resource.Reader = (*Reader)(nil)

// New returns a Reader that shells to podmanPath (default "podman", resolved
// against PATH when empty).
func New(podmanPath string) *Reader {
	if podmanPath == "" {
		podmanPath = defaultPodman
	}
	return &Reader{
		podman:      podmanPath,
		inheritEnv:  append([]string(nil), defaultInheritedEnv...),
		now:         time.Now,
		imageBytesC: map[string]uint64{},
	}
}

// Measure implements resource.Reader. One Usage per target, in order, keyed
// by Backend. A target the runtime cannot answer for comes back Measured
// false with a Note; the call returns an error only when no target at all
// could be reached, so one dead container never hides the rest.
func (r *Reader) Measure(ctx context.Context, targets []resource.Target) ([]resource.Usage, error) {
	out := make([]resource.Usage, 0, len(targets))
	reached := 0
	for _, t := range targets {
		u := resource.Usage{Backend: t.Backend, ObservedAt: r.now().UTC()}
		st, err := r.stats(ctx, t.ContainerName)
		if err != nil {
			// The runtime itself did not answer for this container (it is not
			// running, or podman could not be asked). A placeholder row, not a
			// whole-call failure -- unless every target does this, caught below.
			u.Measured = false
			u.Note = notRunning(err)
			out = append(out, u)
			continue
		}
		reached++
		if !st.ok {
			// podman answered, but its output did not parse into the two
			// numbers we need. Not a crash and not a measurement: a placeholder
			// that says so, so a format change degrades to "not measured"
			// rather than taking the round down.
			u.Measured = false
			u.Note = "the container runtime answered but its stats could not be read"
			out = append(out, u)
			continue
		}
		u.Measured = true
		u.CPUPercent = st.cpu
		u.MemUsedBytes = st.memUsed
		// Network and block-IO are best-effort (design/adr/0073 §3): absent on
		// many rootless setups, in which case they stay zero and do NOT unset
		// Measured -- CPU and memory already stand. They are cumulative counters.
		u.RxBytes, u.TxBytes = st.rx, st.tx
		u.BlkReadBytes, u.BlkWriteBytes = st.blkRead, st.blkWrite
		// MemLimitBytes is NOT read from the runtime: the serve layer fills it
		// from [oci] config, the authoritative ceiling (design/adr/0072 §2).
		// RWBytes and VolumeBytes are 0 by construction (--read-only, --tmpfs
		// only), so `podman ps --size` is deliberately not run.
		u.ImageBytes = r.imageSize(ctx, t.Image)
		out = append(out, u)
	}
	// The only whole-call failure: there were targets and not one could be
	// reached (podman absent, or every container gone). With no targets there
	// is nothing to fail at.
	if len(targets) > 0 && reached == 0 {
		return out, fmt.Errorf("%w: no managed container could be measured; is podman running for this user?", resource.ErrUnavailable)
	}
	return out, nil
}

// env builds the subprocess environment from the allowlist and nothing else.
func (r *Reader) env() []string {
	out := make([]string, 0, len(r.inheritEnv))
	for _, name := range r.inheritEnv {
		if v, ok := os.LookupEnv(name); ok {
			out = append(out, name+"="+v)
		}
	}
	return out
}

// sample is one parsed `podman stats` line: CPU and memory (required for ok),
// and the best-effort cumulative network and block-IO counters.
type sample struct {
	cpu      float64
	memUsed  uint64
	rx       uint64
	tx       uint64
	blkRead  uint64
	blkWrite uint64
	ok       bool
}

// stats runs `podman stats --no-stream --format json <name>` and returns the
// container's CPU, memory and best-effort network and block-IO. err is the
// runtime not answering (the container is not running, or podman could not be
// asked); sample.ok reports whether the output parsed when there was no error.
func (r *Reader) stats(ctx context.Context, containerName string) (sample, error) {
	cctx, cancel := context.WithTimeout(ctx, statsGrace)
	defer cancel()
	cmd := exec.CommandContext(cctx, r.podman, "stats", "--no-stream", "--format", "json", containerName)
	cmd.Env = r.env()
	data, err := cmd.Output()
	if err != nil {
		return sample{}, err
	}
	return parseStats(data), nil
}

// imageSize returns the image's local size in bytes, cached by its
// digest-pinned reference, or 0 when it could not be read. An unreadable
// image size is not a measurement failure for the whole backend: CPU and
// memory are already in hand, and disk is the derived part.
func (r *Reader) imageSize(ctx context.Context, image string) uint64 {
	if image == "" {
		return 0
	}
	r.mu.Lock()
	if v, cached := r.imageBytesC[image]; cached {
		r.mu.Unlock()
		return v
	}
	r.mu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, imageGrace)
	defer cancel()
	// --format '{{.Size}}' prints the number alone. No container is named, so
	// no Config.Env is read; the image reference is a content address.
	cmd := exec.CommandContext(cctx, r.podman, "image", "inspect", image, "--format", "{{.Size}}")
	cmd.Env = r.env()
	data, err := cmd.Output()
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0
	}
	r.mu.Lock()
	r.imageBytesC[image] = n
	r.mu.Unlock()
	return n
}

// notRunning renders an exec error as a Note an operator can act on, without
// quoting the runtime's own output (which could carry a container spec).
func notRunning(err error) string {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		// podman exits non-zero for "no such container" too, which is the
		// ordinary "backend is not up" case.
		return resource.NotRunningNote
	}
	return "the container runtime could not be asked about this backend: " + err.Error()
}

// statLine is one object of `podman stats --format json`. Only the three
// fields we need are declared, each a flexible type because podman has
// printed both a JSON number and a human string for them across versions
// (design/adr/0072 §6). An unparseable field leaves its number zero and its
// ok false, which Measure turns into Measured=false, never a crash.
type statLine struct {
	Name     string    `json:"Name"`
	CPU      flexFloat `json:"CPU"`
	MemUsage flexBytes `json:"MemUsage"`
	// NetIO and BlockIO are "rx / tx" and "read / write" pairs podman prints
	// in the same stats line (design/adr/0073 §3). Best-effort: a half podman
	// prints as "--" (common for rootless NetIO) reads as zero, and an absent
	// field leaves the pair unset -- neither unsets the sample's ok.
	NetIO   flexPair `json:"NetIO"`
	BlockIO flexPair `json:"BlockIO"`
}

// parseStats reads the first line of a `podman stats --format json` array.
// sample.ok is false when the array is empty or either CPU or memory could not
// be read. Exactly one container is asked for, so the first line is it. Network
// and block-IO are filled when present and left zero when not; they never
// decide ok.
func parseStats(data []byte) sample {
	var lines []statLine
	if err := json.Unmarshal(data, &lines); err != nil || len(lines) == 0 {
		return sample{}
	}
	l := lines[0]
	// Both must have read for the sample to be a measurement: a line with a
	// CPU but no memory, or the reverse, is a format we do not understand.
	if !l.CPU.ok || !l.MemUsage.ok {
		return sample{}
	}
	s := sample{cpu: float64(l.CPU.v), memUsed: uint64(l.MemUsage.v), ok: true}
	if l.NetIO.ok {
		s.rx, s.tx = l.NetIO.a, l.NetIO.b
	}
	if l.BlockIO.ok {
		s.blkRead, s.blkWrite = l.BlockIO.a, l.BlockIO.b
	}
	return s
}

// flexPair accepts a podman "a / b" counter string (NetIO "1.2kB / 350B",
// BlockIO "0B / 4.1MB"), keeping both halves in bytes. ok is true when at least
// one half parsed, so a rootless "-- / --" leaves the pair at zero and unset.
// Never an error: a form we do not understand leaves ok false.
type flexPair struct {
	a, b uint64
	ok   bool
}

func (p *flexPair) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == `""` {
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		i := strings.IndexByte(inner, '/')
		if i < 0 {
			return nil
		}
		av, aok := parseHumanBytes(strings.TrimSpace(inner[:i]))
		bv, bok := parseHumanBytes(strings.TrimSpace(inner[i+1:]))
		p.a, p.b = av, bv
		p.ok = aok || bok
	}
	return nil
}

// flexFloat accepts a JSON number (12.4) or a string ("12.40%"): the CPU
// share podman reports either way.
type flexFloat struct {
	v  float64
	ok bool
}

func (f *flexFloat) UnmarshalJSON(b []byte) error {
	// Never an error: a form we do not understand leaves ok false, and
	// parseStats turns that into Measured=false.
	s := strings.TrimSpace(string(b))
	if s == "null" || s == `""` {
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.TrimSuffix(strings.TrimSpace(s[1:len(s)-1]), "%")
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return nil
	}
	f.v, f.ok = v, true
	return nil
}

// flexBytes accepts a JSON number (bytes) or a string ("180MiB / 512MiB",
// of which only the used half is read): the memory use podman reports either
// way.
type flexBytes struct {
	v  uint64
	ok bool
}

func (f *flexBytes) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == `""` {
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		// "180MiB / 512MiB" -> "180MiB": the used side is before the slash.
		inner := s[1 : len(s)-1]
		if i := strings.IndexByte(inner, '/'); i >= 0 {
			inner = inner[:i]
		}
		n, okp := parseHumanBytes(strings.TrimSpace(inner))
		if !okp {
			return nil
		}
		f.v, f.ok = n, true
		return nil
	}
	// A bare JSON number is bytes. Parsed as a float first so "1.8e8" and a
	// fractional byte count (podman has printed both) still read.
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return nil
	}
	f.v, f.ok = uint64(v), true
	return nil
}

// byteUnits maps podman's size suffixes to their multiplier. podman uses
// binary units (MiB = 1024^2) and also prints bare "B".
var byteUnits = []struct {
	suffix string
	mult   float64
}{
	{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10},
	{"GB", 1e9}, {"MB", 1e6}, {"kB", 1e3}, {"KB", 1e3},
	{"B", 1},
}

// parseHumanBytes reads "180MiB", "1.5GiB", "512kB" or "4096B" into bytes.
func parseHumanBytes(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	for _, u := range byteUnits {
		if strings.HasSuffix(s, u.suffix) {
			num := strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			v, err := strconv.ParseFloat(num, 64)
			if err != nil || v < 0 {
				return 0, false
			}
			return uint64(v * u.mult), true
		}
	}
	// No unit: treat as bare bytes.
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return uint64(v), true
}
