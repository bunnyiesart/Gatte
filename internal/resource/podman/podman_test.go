package podman

import "testing"

// TestParseStats_NumericForm: the form where podman prints bytes and a float
// percent as JSON numbers.
func TestParseStats_NumericForm(t *testing.T) {
	fixture := []byte(`[
	  {"Name":"mcp-gw-casemgmt-ab","CPU":12.4,"MemUsage":188743680,"MemLimit":536870912}
	]`)
	s := parseStats(fixture)
	if !s.ok {
		t.Fatalf("parseStats ok=false, want true")
	}
	if s.cpu != 12.4 {
		t.Errorf("cpu = %v, want 12.4", s.cpu)
	}
	if s.memUsed != 188743680 {
		t.Errorf("mem = %d, want 188743680", s.memUsed)
	}
}

// TestParseStats_StringForm: the form where podman prints "12.40%",
// "180MiB / 512MiB", and the NetIO/BlockIO pairs as strings. Both halves of
// each pair are kept.
func TestParseStats_StringForm(t *testing.T) {
	fixture := []byte(`[
	  {"Name":"mcp-gw-casemgmt-ab","CPU":"12.40%","MemUsage":"180MiB / 512MiB","MemPerc":"35.16%","NetIO":"1.2kB / 350B","BlockIO":"4MB / 8MB"}
	]`)
	s := parseStats(fixture)
	if !s.ok {
		t.Fatalf("parseStats ok=false, want true")
	}
	if s.cpu != 12.40 {
		t.Errorf("cpu = %v, want 12.40", s.cpu)
	}
	if want := uint64(180 << 20); s.memUsed != want {
		t.Errorf("mem = %d, want %d", s.memUsed, want)
	}
	if s.rx != 1200 || s.tx != 350 {
		t.Errorf("net = %d / %d, want 1200 / 350", s.rx, s.tx)
	}
	if s.blkRead != 4_000_000 || s.blkWrite != 8_000_000 {
		t.Errorf("block = %d / %d, want 4000000 / 8000000", s.blkRead, s.blkWrite)
	}
}

// TestParseStats_NetIOAbsentIsStillMeasured: rootless podman prints "-- / --"
// for NetIO (or omits it). CPU and memory still make the sample measured, and
// the network counters stay zero (design/adr/0073 §3).
func TestParseStats_NetIOAbsentIsStillMeasured(t *testing.T) {
	fixture := []byte(`[
	  {"Name":"mcp-gw-casemgmt-ab","CPU":"5.0%","MemUsage":"10MiB / 512MiB","NetIO":"-- / --"}
	]`)
	s := parseStats(fixture)
	if !s.ok {
		t.Fatalf("parseStats ok=false, want true for a line with CPU+mem but no net")
	}
	if s.rx != 0 || s.tx != 0 || s.blkRead != 0 || s.blkWrite != 0 {
		t.Errorf("absent net/block should be zero, got rx=%d tx=%d br=%d bw=%d", s.rx, s.tx, s.blkRead, s.blkWrite)
	}
}

// TestParseStats_Defensive: an empty array and garbage both come back ok
// false, never a panic.
func TestParseStats_Defensive(t *testing.T) {
	for label, in := range map[string]string{
		"empty array":      `[]`,
		"not json":         `podman: command not found`,
		"object not array": `{"Name":"x"}`,
		"missing fields":   `[{"Name":"x"}]`,
		"null cpu":         `[{"Name":"x","CPU":null,"MemUsage":1024}]`,
		"unparseable cpu":  `[{"Name":"x","CPU":"n/a","MemUsage":1024}]`,
	} {
		if parseStats([]byte(in)).ok {
			t.Errorf("%s: parseStats ok=true, want false", label)
		}
	}
}

func TestParseHumanBytes(t *testing.T) {
	cases := map[string]struct {
		in   string
		want uint64
		ok   bool
	}{
		"MiB":      {"180MiB", 180 << 20, true},
		"GiB frac": {"1.5GiB", uint64(1.5 * (1 << 30)), true},
		"KiB":      {"512KiB", 512 << 10, true},
		"bare B":   {"4096B", 4096, true},
		"no unit":  {"4096", 4096, true},
		"GB si":    {"2GB", 2_000_000_000, true},
		"bad":      {"later", 0, false},
	}
	for label, c := range cases {
		got, ok := parseHumanBytes(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s: parseHumanBytes(%q) = %d, %v; want %d, %v", label, c.in, got, ok, c.want, c.ok)
		}
	}
}

// TestNew_DefaultsPodmanPath: an empty path resolves to the default rather
// than exec'ing "".
func TestNew_DefaultsPodmanPath(t *testing.T) {
	if r := New(""); r.podman != defaultPodman {
		t.Errorf("New(\"\").podman = %q, want %q", r.podman, defaultPodman)
	}
	if r := New("/usr/local/bin/podman"); r.podman != "/usr/local/bin/podman" {
		t.Errorf("podman path not kept: %q", r.podman)
	}
}
