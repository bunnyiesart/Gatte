package podman

import "testing"

// TestParseStats_NumericForm: the form where podman prints bytes and a float
// percent as JSON numbers.
func TestParseStats_NumericForm(t *testing.T) {
	fixture := []byte(`[
	  {"Name":"mcp-gw-casemgmt-ab","CPU":12.4,"MemUsage":188743680,"MemLimit":536870912}
	]`)
	cpu, mem, ok := parseStats(fixture)
	if !ok {
		t.Fatalf("parseStats ok=false, want true")
	}
	if cpu != 12.4 {
		t.Errorf("cpu = %v, want 12.4", cpu)
	}
	if mem != 188743680 {
		t.Errorf("mem = %d, want 188743680", mem)
	}
}

// TestParseStats_StringForm: the form where podman prints "12.40%" and
// "180MiB / 512MiB" as strings.
func TestParseStats_StringForm(t *testing.T) {
	fixture := []byte(`[
	  {"Name":"mcp-gw-casemgmt-ab","CPU":"12.40%","MemUsage":"180MiB / 512MiB","MemPerc":"35.16%"}
	]`)
	cpu, mem, ok := parseStats(fixture)
	if !ok {
		t.Fatalf("parseStats ok=false, want true")
	}
	if cpu != 12.40 {
		t.Errorf("cpu = %v, want 12.40", cpu)
	}
	if want := uint64(180 << 20); mem != want {
		t.Errorf("mem = %d, want %d", mem, want)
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
		if _, _, ok := parseStats([]byte(in)); ok {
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
