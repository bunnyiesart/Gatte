// Package catalog is the domain of the Docker MCP catalog importer
// (design/adr/0067). It holds the pure, hostile-input logic -- parse the
// catalog.yaml, qualify and grammar-check an image reference, and map one
// `type: server` entry onto a registry.UpstreamServer{Transport:"oci"} --
// with no I/O of its own. Fetching the catalog over HTTPS and resolving an
// index digest with skopeo are injected ports (ports.go), so every test in
// this package runs with a fixture catalog and a fake resolver: no network,
// no skopeo, no podman.
//
// Per the ports & adapters split this project follows
// (context/05-testabilidade-e-contratos.md), this file touches no network
// and no process: the skopeo and HTTPS adapters live behind the interfaces
// in ports.go.
package catalog

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/bunnyiesart/Gatte/internal/visible"
)

// DefaultRegistry is the registry an mcp/ image is anchored to. It is a
// constant built into Gatte, deliberately NOT the host's
// unqualified-search-registries list from containers.conf: resolving a short
// name through that list is the unsigned-input hole ADR-0028 §D path 6 names,
// where "namespace mcp/" could resolve to an attacker's registry. The "is
// this mcp/" decision is taken against this fixed value and the already-split
// registry of the ref, never a substring of the raw catalog string.
const DefaultRegistry = "docker.io"

// mcpOrg is the first path component an mcp/ image must carry, compared
// EXACTLY and never as a substring: docker.io/mcp/foo is mcp/, but
// docker.io/mcp-evil/foo and docker.io/notmcp/foo are not (ADR-0067 §2).
const mcpOrg = "mcp"

// Typed refusals from the ref gate. Each names the rule broken so the
// importer can show the operator what was wrong rather than a sanitised
// guess -- a hostile ref is refused, never silently rewritten (ADR-0067 §2).
var (
	ErrEmptyRef      = fmt.Errorf("catalog: empty image reference")
	ErrHiddenRef     = fmt.Errorf("catalog: image reference contains hidden code points")
	ErrNonPrintable  = fmt.Errorf("catalog: image reference contains whitespace or control characters")
	ErrLeadingDash   = fmt.Errorf("catalog: image reference begins with '-' (it would read as a command-line flag)")
	ErrMetacharacter = fmt.Errorf("catalog: image reference contains a shell metacharacter")
	ErrBadRefGrammar = fmt.Errorf("catalog: image reference is not a valid OCI tag reference")
	ErrShortName     = fmt.Errorf("catalog: image reference is a short name with no registry; it is refused rather than resolved through the host's search list (design/adr/0028 §D, design/adr/0067 §2)")
	ErrNotMCP        = fmt.Errorf("catalog: image reference is not anchored to " + DefaultRegistry + "/" + mcpOrg + "/ (registry and first path component, compared exactly)")
)

// refCharset is the strict allowlist a raw catalog ref is checked against
// before it ever reaches a shell-out. It mirrors the printable-ASCII,
// metacharacter-free discipline registry.validateImage already applies to the
// digest half of an image (internal/registry/registry.go): the first
// character must be alphanumeric (so a leading '-' can never read as a flag)
// and the rest is only the characters an OCI reference is built from --
// letters, digits, and '.', '_', '-', '/', ':', '@'. Everything a shell would
// act on (whitespace, ';', '|', '&', '$', '(', ')', backtick, '<', '>', '*',
// '?', quotes, '=', newline) falls outside it and is refused.
var refCharset = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)

// ociTagReference mirrors registry.go's ociReference grammar (hostPart /
// pathPart / tag), minus the "@sha256:<64 hex>" digest the registry entry
// requires: the catalog refers an image by TAG, and the digest is appended
// only after IndexResolver resolves the index (ADR-0067 §4 point 1). Keeping
// a separate copy rather than exporting the registry's regexp keeps the
// grammar readable at the one place a catalog ref is checked; the two are the
// same shape on purpose.
var ociTagReference = func() *regexp.Regexp {
	const (
		hostPart = `(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])`
		host     = hostPart + `(?:\.` + hostPart + `)*(?::[0-9]+)?`
		pathPart = `[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*`
		tag      = `[\w][\w.-]{0,127}`
	)
	return regexp.MustCompile(`^(?:` + host + `/)?` + pathPart + `(?:/` + pathPart + `)*(?::` + tag + `)?$`)
}()

// shellMetacharacters are the bytes that would be acted on by a shell if a
// ref were ever interpolated into a command line. refCharset already refuses
// all of them; they are listed here only so the grammar check can name the
// specific class before the generic one, which is the more useful message.
const shellMetacharacters = " \t\r\n;|&$()<>*?`'\"\\=!{}[]~"

// ValidateRefGrammar is the first gate the raw catalog image string passes,
// run BEFORE any qualification or shell-out (ADR-0067 §2, REF RULES order 1).
// It is a pure function over hostile input: empty, hidden code points,
// non-printable ASCII, a leading dash, a shell metacharacter and anything
// outside the OCI tag grammar are each refused with the rule they broke.
func ValidateRefGrammar(raw string) error {
	if raw == "" {
		return ErrEmptyRef
	}
	// Hidden code points first: reuse the one definition of "does not draw"
	// the Operator Console escapes by (internal/visible), exactly as
	// registry.validateImage refuses them for the digest half. A zero-width
	// or bidi character in a ref is never legitimate and must not reach the
	// grammar, the display, or the shell.
	if n := visible.Hidden(raw); n > 0 {
		return fmt.Errorf("%w: %q has %d hidden character(s)", ErrHiddenRef, visible.Escape(raw), n)
	}
	// Printable ASCII only. Catching whitespace and controls here gives a
	// clearer message than the charset regexp alone, and covers a CR/LF that
	// a terminal would act on.
	for _, r := range raw {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("%w: %+q", ErrNonPrintable, raw)
		}
	}
	// A leading '-' is refused before the generic grammar so the message
	// names the actual danger: passed to skopeo/cosign it would be read as a
	// flag, which is why the shell-out also puts a "--" before it.
	if raw[0] == '-' {
		return fmt.Errorf("%w: %q", ErrLeadingDash, raw)
	}
	if i := strings.IndexAny(raw, shellMetacharacters); i >= 0 {
		return fmt.Errorf("%w: %q contains %q", ErrMetacharacter, raw, string(raw[i]))
	}
	if !refCharset.MatchString(raw) {
		return fmt.Errorf("%w: %q", ErrBadRefGrammar, raw)
	}
	if !ociTagReference.MatchString(raw) {
		return fmt.Errorf("%w: %+q must be [HOST[:PORT]/]PATH[:TAG], PATH in lowercase", ErrBadRefGrammar, raw)
	}
	return nil
}

// splitRegistry separates the registry component from the remainder of a ref
// using the standard distribution/reference heuristic: the part before the
// first '/' is a registry only if it carries a '.', a ':' (a port), or is
// exactly "localhost". Otherwise the ref is unqualified (a short name) and the
// registry is "". This is deterministic and built-in; it never consults the
// host's search list.
func splitRegistry(raw string) (registry, remainder string) {
	i := strings.IndexByte(raw, '/')
	if i < 0 {
		return "", raw
	}
	first := raw[:i]
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return first, raw[i+1:]
	}
	return "", raw
}

// canonicalRegistry folds Docker Hub's registry aliases onto DefaultRegistry
// so the mcp/ anchor decision is taken against one canonical name. The real
// catalog and daemon use "docker.io"; "index.docker.io" and
// "registry-1.docker.io" are the same registry under other spellings.
func canonicalRegistry(registry string) string {
	switch registry {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		return DefaultRegistry
	default:
		return registry
	}
}

// Qualify returns the canonical, fully-qualified form of a raw catalog ref,
// or ErrShortName when the ref carries no explicit registry. It runs
// ValidateRefGrammar first, so Qualify's output is always grammar-clean.
//
// Import REQUIRES full qualification (ADR-0067 §2, REF RULES order 4): a bare
// "mcp/foo" is refused rather than silently prefixed, because the one safe
// thing to prefix with would be a guess, and the catalog ref is untrusted.
// Qualification here only normalises the registry spelling of an
// already-qualified ref; it never invents a registry.
func Qualify(raw string) (string, error) {
	if err := ValidateRefGrammar(raw); err != nil {
		return "", err
	}
	registry, remainder := splitRegistry(raw)
	if registry == "" {
		return "", fmt.Errorf("%w: %q", ErrShortName, raw)
	}
	return canonicalRegistry(registry) + "/" + remainder, nil
}

// IsMCPClass reports whether an ALREADY-qualified ref is the mcp/ class:
// registry == DefaultRegistry AND the first path component == mcpOrg, both
// compared exactly. Sub-paths under mcp/ are allowed (docker.io/mcp/foo/bar),
// but docker.io/mcp-evil/foo and docker.io/notmcp/foo are not, and the
// substring "mcp/" anywhere in the string is never consulted (ADR-0067 §2).
func IsMCPClass(qualified string) bool {
	registry, remainder := splitRegistry(qualified)
	if canonicalRegistry(registry) != DefaultRegistry {
		return false
	}
	org := remainder
	if i := strings.IndexByte(remainder, '/'); i >= 0 {
		org = remainder[:i]
	}
	return org == mcpOrg
}

// QualifyForImport is the full ref gate for `catalog import`: grammar, then
// deterministic qualification, then the exact mcp/ anchor decision. It
// returns the canonical ref and whether it is the mcp/ class. A non-mcp/ ref
// is refused with ErrNotMCP: this slice imports only the mcp/ namespace, the
// one the best-effort origin check would ever apply to (ADR-0067 §2/§3).
func QualifyForImport(raw string) (qualified string, isMCP bool, err error) {
	qualified, err = Qualify(raw)
	if err != nil {
		return "", false, err
	}
	if !IsMCPClass(qualified) {
		return "", false, fmt.Errorf("%w: %q", ErrNotMCP, qualified)
	}
	return qualified, true, nil
}

// RepositoryOf returns a qualified ref with any ":tag" stripped, the form the
// index digest is appended to for the stored entry. A tag is never written to
// the entry (ADR-0067 §2); the digest, resolved from the index, is the
// authority. The tag is the part after the last ':' that follows the last
// '/', so a registry port (localhost:5000/...) is left alone.
func RepositoryOf(qualified string) string {
	slash := strings.LastIndexByte(qualified, '/')
	colon := strings.LastIndexByte(qualified, ':')
	if colon > slash {
		return qualified[:colon]
	}
	return qualified
}

// dockerTransport is skopeo's transport prefix for a registry image. skopeo
// names what to inspect as "transport:reference"; given a bare reference it
// refuses with "Invalid image name, expected colon-separated
// transport:reference", so the index-digest probe never resolves without it.
// "docker://" selects the registry (containers/image) transport -- the one a
// docker.io/mcp/ ref lives on. It is a fixed constant prepended to the
// already-grammar-checked ref, so it rides in front without widening the ref
// gate (ValidateRefGrammar still runs over the bare ref) or disturbing the
// "--" discipline. (ADR-0067 §4 point 1; the bare-ref form was a bug that
// passed the fake but would fail live skopeo on the Linux host.)
const dockerTransport = "docker://"

// SkopeoInspectArgv builds the argv for the index-digest probe:
//
//	skopeo inspect --raw -- docker://<qualifiedRef>
//
// The "--" separator is load-bearing and tested: even though
// ValidateRefGrammar already refuses a leading '-', the separator is
// belt-and-suspenders (ADR-0067 §2) so a ref can never be read as a flag by
// skopeo. --raw asks for the manifest-list (index) bytes, not a
// platform-selected sub-manifest, so the digest is the index's and does not
// depend on the host's architecture (ADR-0067 §4 point 1). The "docker://"
// transport prefix is required by skopeo and is a constant (dockerTransport),
// not part of the untrusted ref.
func SkopeoInspectArgv(qualifiedRef string) []string {
	return []string{"inspect", "--raw", "--", dockerTransport + qualifiedRef}
}

// CosignVerifyArgv builds the argv for a best-effort origin verification over
// a digest-pinned ref. Like the skopeo argv it places "--" before the ref.
// It is kept here with the other shell-out argv builders so the "--"
// discipline is tested in one place; wiring cosign is deferred (ADR-0067 §3).
func CosignVerifyArgv(pinnedRef string) []string {
	return []string{"verify", "--", pinnedRef}
}
