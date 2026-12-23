package catalog

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/bunnyiesart/Gatte/internal/registry"
)

// testDigest is a well-formed index digest, the shape the resolver returns.
const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// qualifyT is a test helper: qualify a catalog image or fail.
func qualifyT(t *testing.T, image string) string {
	t.Helper()
	ref, _, err := QualifyForImport(image)
	if err != nil {
		t.Fatalf("QualifyForImport(%q): %v", image, err)
	}
	return ref
}

// TestBuildEntry_HappyPath maps a type:server entry onto the exact oci entry a
// hand-written one would be: Transport oci, image pinned to the INDEX digest
// (never the tag), network none, env var NAMES only, and the literal-value env
// surfaced to the operator rather than written.
func TestBuildEntry_HappyPath(t *testing.T) {
	e := &Entry{
		Name:  "time",
		Type:  TypeServer,
		Image: "docker.io/mcp/time:latest",
		Config: ConfigSpec{
			Secrets: []SecretSpec{{Name: "time.api_key", Env: "TIME_API_KEY"}},
			Env:     []EnvSpec{{Name: "TIME_TZ_DEFAULT", Value: "UTC"}},
		},
		Run: RunSpec{DisableNetwork: true},
	}
	ref := qualifyT(t, e.Image)
	res, err := BuildEntry(e, ref, testDigest)
	if err != nil {
		t.Fatalf("BuildEntry: %v", err)
	}
	got := res.Entry
	if got.Transport != registry.TransportOCI {
		t.Errorf("transport = %q, want oci", got.Transport)
	}
	wantImage := "docker.io/mcp/time@" + testDigest
	if got.Image != wantImage {
		t.Errorf("image = %q, want %q (index digest, no tag)", got.Image, wantImage)
	}
	if strings.Contains(got.Image, ":latest") {
		t.Errorf("image %q still carries the tag", got.Image)
	}
	if !slices.Equal(got.Args, []string{"--network=none"}) {
		t.Errorf("args = %q, want [--network=none]", got.Args)
	}
	if !slices.Equal(got.EnvVarNames, []string{"TIME_API_KEY", "TIME_TZ_DEFAULT"}) {
		t.Errorf("env var names = %q, want [TIME_API_KEY TIME_TZ_DEFAULT]", got.EnvVarNames)
	}
	if !slices.Equal(res.LiteralEnvNames, []string{"TIME_TZ_DEFAULT"}) {
		t.Errorf("literal env names = %q, want [TIME_TZ_DEFAULT]", res.LiteralEnvNames)
	}
	// The built entry must satisfy the registry's own contract, exactly like a
	// hand-written one (ADR-0067 §6).
	if err := got.Validate(); err != nil {
		t.Errorf("built entry fails registry.Validate: %v", err)
	}
}

// TestBuildEntry_NoValueNotWritten proves a config.env literal value is never
// put in EnvVarNames as a value, only surfaced by name.
func TestBuildEntry_DisableNetworkMapsToNone(t *testing.T) {
	e := &Entry{Name: "n", Type: TypeServer, Image: "docker.io/mcp/n", Run: RunSpec{DisableNetwork: true}}
	res, err := BuildEntry(e, qualifyT(t, e.Image), testDigest)
	if err != nil {
		t.Fatalf("BuildEntry: %v", err)
	}
	if !slices.Equal(res.Entry.Args, []string{"--network=none"}) {
		t.Errorf("disableNetwork:true -> args %q, want [--network=none]", res.Entry.Args)
	}
}

// TestBuildEntry_Refusals is one case per field ADR-0067 §1 refuses, each
// naming the offending field.
func TestBuildEntry_Refusals(t *testing.T) {
	for _, tc := range []struct {
		name      string
		entry     *Entry
		wantField string
	}{
		{
			"remote",
			&Entry{Name: "r", Type: TypeRemote, Image: "docker.io/mcp/r"},
			"type",
		},
		{
			"poci",
			&Entry{Name: "p", Type: TypePOCI, Image: "docker.io/mcp/p"},
			"type",
		},
		{
			"command",
			&Entry{Name: "c", Type: TypeServer, Image: "docker.io/mcp/c", Run: RunSpec{Command: StringOrSlice{"--flag"}}},
			"run.command",
		},
		{
			"volumes",
			&Entry{Name: "v", Type: TypeServer, Image: "docker.io/mcp/v", Run: RunSpec{Volumes: []string{"/host:/c"}}},
			"run.volumes",
		},
		{
			"allowHosts",
			&Entry{Name: "a", Type: TypeServer, Image: "docker.io/mcp/a", Run: RunSpec{AllowHosts: []string{"api.example"}}},
			"run.allowHosts",
		},
		{
			"bad name",
			&Entry{Name: "Has Space", Type: TypeServer, Image: "docker.io/mcp/x"},
			"name",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Qualify leniently: these refusals are about the entry, not the
			// ref, so give a valid ref where the entry has an importable one.
			ref := "docker.io/mcp/placeholder"
			if r, _, err := QualifyForImport(tc.entry.Image); err == nil {
				ref = r
			}
			_, err := BuildEntry(tc.entry, ref, testDigest)
			var ref0067 *Refusal
			if !errors.As(err, &ref0067) {
				t.Fatalf("BuildEntry(%s) = %v, want a *Refusal", tc.name, err)
			}
			if ref0067.Field != tc.wantField {
				t.Errorf("refusal field = %q, want %q", ref0067.Field, tc.wantField)
			}
		})
	}
}

// TestBuildEntry_RejectsBadDigest refuses a resolver output that is not a
// pinned index digest -- a plain error, not a Refusal.
func TestBuildEntry_RejectsBadDigest(t *testing.T) {
	e := &Entry{Name: "n", Type: TypeServer, Image: "docker.io/mcp/n"}
	_, err := BuildEntry(e, qualifyT(t, e.Image), "not-a-digest")
	if err == nil {
		t.Fatal("BuildEntry with a bad digest returned nil")
	}
	var r *Refusal
	if errors.As(err, &r) {
		t.Errorf("bad digest should be a plain error, got a *Refusal: %v", err)
	}
}

// TestEnvVarNames_NamesOnlyDeduped proves names come from both secrets and
// env, de-duplicated, order stable, and a blank name is dropped.
func TestEnvVarNames_NamesOnlyDeduped(t *testing.T) {
	e := &Entry{
		Config: ConfigSpec{
			Secrets: []SecretSpec{{Env: "A"}, {Env: ""}, {Env: "B"}},
			Env:     []EnvSpec{{Name: "B"}, {Name: "C"}},
		},
	}
	got := envVarNames(e)
	if !slices.Equal(got, []string{"A", "B", "C"}) {
		t.Errorf("envVarNames = %q, want [A B C]", got)
	}
}

// TestLiteralEnvNames_SkipsBlankAndDedups: the literal-value env list drops a
// blank name and de-duplicates, matching envVarNames, so a malformed catalog
// entry never yields a blank or repeated "place this in the vault" name.
func TestLiteralEnvNames_SkipsBlankAndDedups(t *testing.T) {
	e := &Entry{
		Config: ConfigSpec{
			Env: []EnvSpec{
				{Name: "REGION", Value: "us-en"},
				{Name: "", Value: "x"},       // value but no name -> skipped
				{Name: "REGION", Value: "y"}, // duplicate -> kept once
				{Name: "DEBUG"},              // no value -> not a literal
			},
		},
	}
	got := literalEnvNames(e)
	if !slices.Equal(got, []string{"REGION"}) {
		t.Errorf("literalEnvNames = %q, want [REGION]", got)
	}
}
