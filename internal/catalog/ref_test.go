package catalog

import (
	"slices"
	"strings"
	"testing"
)

// TestQualifyForImport_AttackInputs is the hostile-input table ADR-0067 names
// (REF RULES). The ref is untrusted catalog data headed for a shell-out, so
// every one of these must be refused or classified exactly as the ADR says --
// there is no "sanitise and continue".
func TestQualifyForImport_AttackInputs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		wantRef  string // the canonical ref, when accepted
		accepted bool
	}{
		// Accepted: the mcp/ class, by exact registry+org.
		{"mcp org", "docker.io/mcp/foo", "docker.io/mcp/foo", true},
		{"mcp sub-path", "docker.io/mcp/foo/bar", "docker.io/mcp/foo/bar", true},
		{"mcp with tag", "docker.io/mcp/foo:1.2.3", "docker.io/mcp/foo:1.2.3", true},
		{"docker hub alias normalises", "index.docker.io/mcp/foo", "docker.io/mcp/foo", true},

		// Refused: not the mcp/ class.
		{"other registry", "evil.com/mcp/foo", "", false},
		{"org not mcp", "docker.io/notmcp/foo", "", false},
		{"org mcp substring", "docker.io/mcp-evil/foo", "", false},

		// Refused: short name, never resolved via the host search list.
		{"short name", "mcp/foo", "", false},

		// Refused: a leading dash reads as a flag.
		{"leading dash", "-mcp/foo", "", false},
		{"flag lookalike", "--network=none", "", false},

		// Refused: shell metacharacters.
		{"semicolon", "docker.io/mcp/foo:tag;rm -rf /", "", false},
		{"pipe", "docker.io/mcp/foo|whoami", "", false},
		{"subshell", "docker.io/mcp/foo$(id)", "", false},
		{"backtick", "docker.io/mcp/foo`id`", "", false},

		// Refused: whitespace / newline.
		{"embedded newline", "docker.io/mcp/foo\nevil", "", false},
		{"leading whitespace", " docker.io/mcp/foo", "", false},
		{"trailing whitespace", "docker.io/mcp/foo ", "", false},

		// Refused: hidden / zero-width code points (visible.Hidden).
		{"zero width", "docker.io/mcp/fo\u200bo", "", false},
		{"bidi override", "docker.io/mcp/\u202efoo", "", false},

		// Refused: empty.
		{"empty", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref, isMCP, err := QualifyForImport(tc.raw)
			if tc.accepted {
				if err != nil {
					t.Fatalf("QualifyForImport(%q) = error %v, want accepted", tc.raw, err)
				}
				if !isMCP {
					t.Errorf("QualifyForImport(%q) isMCP=false, want true", tc.raw)
				}
				if ref != tc.wantRef {
					t.Errorf("QualifyForImport(%q) = %q, want %q", tc.raw, ref, tc.wantRef)
				}
				return
			}
			if err == nil {
				t.Fatalf("QualifyForImport(%q) = %q, want refused", tc.raw, ref)
			}
		})
	}
}

// TestIsMCPClass_ExactComponents proves the anchor is by exact path
// component, not substring, on an already-qualified ref.
func TestIsMCPClass_ExactComponents(t *testing.T) {
	for _, tc := range []struct {
		ref  string
		want bool
	}{
		{"docker.io/mcp/foo", true},
		{"docker.io/mcp/foo/bar", true},
		{"docker.io/mcp-evil/foo", false},
		{"docker.io/notmcp/foo", false},
		{"docker.io/xmcp/foo", false},
		{"evil.com/mcp/foo", false},
	} {
		if got := IsMCPClass(tc.ref); got != tc.want {
			t.Errorf("IsMCPClass(%q) = %v, want %v", tc.ref, got, tc.want)
		}
	}
}

// TestSkopeoArgv_SeparatorBeforeRef is the belt-and-suspenders proof ADR-0067
// asks for: even a ref beginning with '-' (which the grammar already refuses)
// survives the shell-out because "--" precedes it in the argv.
func TestSkopeoArgv_SeparatorBeforeRef(t *testing.T) {
	ref := "-mcp/foo"
	argv := SkopeoInspectArgv(ref)
	sep := slices.Index(argv, "--")
	// The image argument carries the fixed "docker://" transport prefix skopeo
	// requires in front of the already-checked ref; the bare ref is never the
	// argv element on its own.
	wantImage := "docker://" + ref
	refIdx := slices.Index(argv, wantImage)
	if sep < 0 {
		t.Fatalf("SkopeoInspectArgv(%q) = %q, has no \"--\" separator", ref, argv)
	}
	if refIdx < 0 || refIdx < sep {
		t.Fatalf("SkopeoInspectArgv(%q) = %q, image %q must come after \"--\"", ref, argv, wantImage)
	}
	if slices.Index(argv, ref) >= 0 {
		t.Errorf("SkopeoInspectArgv(%q) = %q passes a bare ref; skopeo rejects it without the docker:// transport", ref, argv)
	}
	if argv[0] != "inspect" || argv[1] != "--raw" {
		t.Errorf("SkopeoInspectArgv = %q, want it to start with `inspect --raw`", argv)
	}
}

// TestCosignArgv_SeparatorBeforeRef is the same proof for the (deferred)
// cosign path: the argv builder places "--" before the ref.
func TestCosignArgv_SeparatorBeforeRef(t *testing.T) {
	ref := "-mcp/foo@sha256:" + strings.Repeat("a", 64)
	argv := CosignVerifyArgv(ref)
	sep := slices.Index(argv, "--")
	refIdx := slices.Index(argv, ref)
	if sep < 0 || refIdx < sep {
		t.Fatalf("CosignVerifyArgv(%q) = %q, ref must come after \"--\"", ref, argv)
	}
}

// TestRepositoryOf strips the tag so the digest is appended to the repository
// only -- a tag is never written to the entry.
func TestRepositoryOf(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"docker.io/mcp/foo:latest", "docker.io/mcp/foo"},
		{"docker.io/mcp/foo", "docker.io/mcp/foo"},
		{"docker.io/mcp/foo/bar:1.2", "docker.io/mcp/foo/bar"},
		{"localhost:5000/mcp/foo:tag", "localhost:5000/mcp/foo"},
		{"localhost:5000/mcp/foo", "localhost:5000/mcp/foo"},
	} {
		if got := RepositoryOf(tc.in); got != tc.want {
			t.Errorf("RepositoryOf(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
