package catalog

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/bunnyiesart/Gatte/internal/registry"
)

// Refusal is a typed, field-naming rejection of a catalog entry. The importer
// shows it to the operator so what did not map is visible, not silent
// (ADR-0067 §1, Consequências "O que não mapeia fica visível"). Field is the
// offending catalog field ("type", "run.command", "run.volumes",
// "run.allowHosts", "name"); Reason is the human sentence.
type Refusal struct {
	Field  string
	Reason string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("refusing %s: %s", r.Field, r.Reason)
}

// indexDigest is "sha256:<64 lowercase hex>", the exact digest shape
// registry.validateImage pins by. BuildEntry checks the resolver's output
// against it so a malformed digest is a clear error here, not a confusing
// registry.ErrInvalid two layers down.
var indexDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// BuildResult is a successful map of a catalog entry onto an oci registry
// entry, plus the things the operator must see before confirming.
type BuildResult struct {
	// Entry is the exact registry.UpstreamServer the importer will register,
	// structurally identical to a hand-written oci entry (ADR-0067 §6).
	Entry registry.UpstreamServer
	// LiteralEnvNames are config.env variables the catalog gave a literal
	// value. The value is NOT written anywhere (the oci model has no field
	// for it); the operator is told to place each in the vault by name
	// (ADR-0067 §2). Names only, never the value.
	LiteralEnvNames []string
}

// BuildEntry maps one catalog Entry onto a registry.UpstreamServer{oci},
// pinned to the resolved index digest, or returns a *Refusal naming the field
// that does not map (ADR-0067 §1/§2). It is pure: qualifiedRef has already
// passed the ref gate and indexDigest comes from the injected resolver.
//
// The produced entry still goes through registry.Validate and the console's
// validateEntry/credentialedStdioRefusal on the way to Register, exactly like
// a hand-written entry -- BuildEntry does the catalog-specific translation,
// not the registry's own contract.
func BuildEntry(e *Entry, qualifiedRef, digest string) (BuildResult, error) {
	// Type gate first: this slice imports only `type: server` (ADR-0067 §1).
	switch e.Type {
	case TypeServer:
		// the importable kind; fall through
	case TypeRemote:
		return BuildResult{}, &Refusal{
			Field:  "type",
			Reason: "a remote entry is a third-party-hosted MCP reached by URL, not an oci container; register it with `gatte remote add` instead (design/adr/0058), which is a different entry and a different trust gate",
		}
	case TypePOCI:
		return BuildResult{}, &Refusal{
			Field:  "type",
			Reason: "a poci entry packages a container per tool; there is no equivalent oci entry for it (design/adr/0067 §1)",
		}
	default:
		return BuildResult{}, &Refusal{
			Field:  "type",
			Reason: fmt.Sprintf("unknown catalog type %q; only %q is imported", e.Type, TypeServer),
		}
	}

	// A command override cannot sit in an oci entry: its Args repeat only the
	// hardened wrapper plus --network, never a command (rejectUnusedByOCI,
	// design/adr/0033/0034). Refused rather than dropped (ADR-0067 §1).
	if e.Run.Command.IsSet() {
		return BuildResult{}, &Refusal{
			Field:  "run.command",
			Reason: "the oci contract has no command override; it runs the image's own entrypoint under a fixed hardened wrapper (design/adr/0033/0034). A server needing a command cannot be imported faithfully",
		}
	}

	// Host-path volumes wait for ADR-0068 (restricted mounts). Until it lands
	// the whole class is refused (ADR-0067 §1).
	if len(e.Run.Volumes) > 0 {
		return BuildResult{}, &Refusal{
			Field:  "run.volumes",
			Reason: "this server mounts host paths, which needs the restricted-mount channel of design/adr/0068; that is merged as design but not yet implemented, so the entry is refused for now (design/adr/0067 §1)",
		}
	}

	// Per-host egress cannot be expressed by the oci contract, which only has
	// whole-network policy (design/adr/0033). Refused rather than silently
	// widened to whole-network, which would be LESS restrictive than the
	// catalog asked for (ADR-0067 §1/§2). The reason carries the whole-network
	// note the operator would need to decide a policy by hand.
	if len(e.Run.AllowHosts) > 0 {
		return BuildResult{}, &Refusal{
			Field:  "run.allowHosts",
			Reason: fmt.Sprintf("the catalog restricts egress to specific hosts (%s), but the oci contract only knows whole-network policy, not a per-host rule (design/adr/0033). Importing it would silently drop the restriction, so it is refused; register by hand with a chosen network policy (none, or a named network) if that egress is acceptable", strings.Join(e.Run.AllowHosts, ", ")),
		}
	}

	// Name is checked, never sanitised (ADR-0067 §2): a catalog name that is
	// not a valid upstream name is refused so the operator chooses, rather
	// than the importer quietly rewriting it into something else.
	if !registry.ValidName(e.Name) {
		return BuildResult{}, &Refusal{
			Field:  "name",
			Reason: fmt.Sprintf("catalog name %q is not a valid upstream name (letters, digits, '_' and '-', starting with a letter or digit, and not the reserved \"gatte\"); it is refused, not sanitised", e.Name),
		}
	}

	if !indexDigest.MatchString(digest) {
		// The resolver returned something that is not a pinned index digest.
		// Not a Refusal (nothing the operator did wrong), a plain error.
		return BuildResult{}, fmt.Errorf("catalog: resolved index digest %q is not \"sha256:<64 hex>\"", digest)
	}

	entry := registry.UpstreamServer{
		Name:      e.Name,
		Transport: registry.TransportOCI,
		// A tag is NEVER written: the repository plus the resolved index
		// digest is the authority (ADR-0067 §2/§4).
		Image:       RepositoryOf(qualifiedRef) + "@" + digest,
		Args:        []string{networkPolicy},
		EnvVarNames: envVarNames(e),
	}

	return BuildResult{
		Entry:           entry,
		LiteralEnvNames: literalEnvNames(e),
	}, nil
}

// networkPolicy is the oci wrapper's network for an imported entry: none, the
// safe whole-network default (ADR-0067 §2, "O default fica none").
// run.disableNetwork:true maps to exactly this, so the faithful translation
// and the safe default are the same wrapper flag. A server that needs egress
// is imported with none and the operator relaxes the policy by hand; the
// importer never widens it on its own, and a per-host allowHosts never
// reaches here -- it is refused above.
const networkPolicy = "--network=none"

// envVarNames is the entry's EnvVarNames: the names a secret is injected as
// (config.secrets[].env) plus the names of config.env variables -- names
// only, never values (ADR-0067 §2). Order is secrets then env, de-duplicated,
// first occurrence kept, so the list is stable for the operator and the
// signature. Blank names are dropped; registry.Validate has the final say on
// shape.
func envVarNames(e *Entry) []string {
	var out []string
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, s := range e.Config.Secrets {
		add(s.Env)
	}
	for _, v := range e.Config.Env {
		add(v.Name)
	}
	return out
}

// literalEnvNames are the config.env variables that carry a literal value in
// the catalog. The value is never imported (the oci model has no field for
// it); the operator is shown each name to place in the vault (ADR-0067 §2).
// Names only -- the value is deliberately not returned, so it never reaches a
// log or the operator's scrollback through this path.
func literalEnvNames(e *Entry) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range e.Config.Env {
		if strings.TrimSpace(v.Value) == "" {
			continue
		}
		// Skip a blank name and de-duplicate, exactly as envVarNames does, so
		// the two lists agree on the same (untrusted, possibly malformed)
		// catalog input and the operator is never shown a blank or repeated
		// "place this in the vault" instruction.
		name := strings.TrimSpace(v.Name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}
