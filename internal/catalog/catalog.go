package catalog

import (
	"fmt"
	"sort"

	"gopkg.in/yaml.v3"
)

// maxCatalogBytes caps the catalog.yaml the parser will accept. The real
// v3 catalog is well under this; the ceiling is here because the bytes are
// untrusted (fetched over the network, or handed in as a file) and a parser
// should never be asked to hold an unbounded document in memory. The HTTPS
// adapter enforces the same ceiling on the wire (https.go).
const maxCatalogBytes = 32 << 20 // 32 MiB

// Catalog is the parsed Docker MCP catalog: a map of entry name to its
// server.yaml-shaped spec, keyed exactly as the catalog's `registry` table
// is. The name is the map key, which is also what `catalog show NAME` and
// `catalog import NAME` select on.
type Catalog struct {
	Registry map[string]*Entry `yaml:"registry"`
}

// Entry is one catalog server.yaml (design/adr/0067 §Contexto). The catalog
// YAML is UNTRUSTED input: third parties edit it, so every field here is data
// to be validated, never a template to execute. Only the subset ADR-0067 §2
// maps is modelled; unknown keys are ignored by the YAML decoder.
type Entry struct {
	// Name is filled from the registry map key by Parse; the catalog does not
	// repeat it inside the entry.
	Name string `yaml:"-"`
	// Image is the TAG reference the catalog publishes. It is the one field
	// that decides which bytes run, so it goes through the ref gate (ref.go)
	// before any shell-out, and a digest is pinned onto it at import time.
	Image string `yaml:"image"`
	// Type is "server" (local containerized, the only kind this slice
	// imports), "remote" (hosted; ADR-0058's path) or "poci" (per-tool).
	Type   string     `yaml:"type"`
	Run    RunSpec    `yaml:"run"`
	Config ConfigSpec `yaml:"config"`
	Source SourceSpec `yaml:"source"`
}

// RunSpec is the catalog's `run` block: the container runtime hints. Only the
// fields ADR-0067 §1/§2 reasons about are modelled.
type RunSpec struct {
	// Command, if set, is the catalog's command override DSL. An oci entry
	// cannot carry a command (rejectUnusedByOCI), so a server needing one is
	// refused (ADR-0067 §1).
	Command StringOrSlice `yaml:"command"`
	// Volumes are host paths the server wants mounted. Refused until ADR-0068
	// (restricted mounts) lands (ADR-0067 §1).
	Volumes []string `yaml:"volumes"`
	// AllowHosts is a per-host egress allowlist. The oci contract only has
	// whole-network policy, so a server with per-host allowHosts is refused
	// rather than silently given whole-network egress (ADR-0067 §1/§2).
	AllowHosts []string `yaml:"allowHosts"`
	// DisableNetwork:true maps faithfully to --network=none.
	DisableNetwork bool `yaml:"disableNetwork"`
}

// ConfigSpec is the catalog's `config` block: the secrets and environment
// variables the server declares.
type ConfigSpec struct {
	Secrets []SecretSpec `yaml:"secrets"`
	Env     []EnvSpec    `yaml:"env"`
}

// SecretSpec is one declared secret. Only Env (the variable name the secret
// is injected as) is imported; example/description are operator guidance, not
// imported values (ADR-0067 §2).
type SecretSpec struct {
	Name string `yaml:"name"`
	Env  string `yaml:"env"`
}

// EnvSpec is one declared environment variable. The Name becomes an entry
// EnvVarName; a literal Value is NEVER written anywhere by the importer --
// the oci model has no field for a value -- and is instead surfaced to the
// operator to place in the vault (ADR-0067 §2).
type EnvSpec struct {
	Name  string `yaml:"name"`
	Value string `yaml:"value"`
}

// SourceSpec carries the upstream commit the image was built from, copied to
// the image's org.opencontainers.image.revision label. It is recorded
// provenance, not a free field (ADR-0067 §2).
type SourceSpec struct {
	Commit string `yaml:"commit"`
}

// StringOrSlice decodes a YAML field that the catalog may write either as a
// single string or as a list of strings (the `command` field appears both
// ways across entries). Its only use here is "is it set at all", so the
// decoded form is a slice and IsSet reports non-emptiness.
type StringOrSlice []string

// UnmarshalYAML accepts a scalar or a sequence.
func (s *StringOrSlice) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Value == "" {
			*s = nil
			return nil
		}
		*s = []string{value.Value}
		return nil
	case yaml.SequenceNode:
		var out []string
		if err := value.Decode(&out); err != nil {
			return err
		}
		*s = out
		return nil
	default:
		return fmt.Errorf("catalog: command must be a string or a list of strings")
	}
}

// IsSet reports whether the command field carried anything.
func (s StringOrSlice) IsSet() bool { return len(s) > 0 }

// Parse decodes catalog.yaml bytes into a Catalog, filling each Entry's Name
// from its registry map key. It is strict about size but lenient about
// unknown keys: the catalog carries far more per entry than this slice reads,
// and the fields it does not model are ignored, not errors.
func Parse(data []byte) (*Catalog, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("catalog: empty document")
	}
	if len(data) > maxCatalogBytes {
		return nil, fmt.Errorf("catalog: document is %d bytes, over the %d-byte ceiling", len(data), maxCatalogBytes)
	}
	var c Catalog
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("catalog: parse: %w", err)
	}
	if c.Registry == nil {
		return nil, fmt.Errorf("catalog: document has no \"registry\" table")
	}
	for name, entry := range c.Registry {
		if entry == nil {
			// A key with no mapping under it. Skip rather than panic: it is
			// malformed catalog data, not something to import.
			delete(c.Registry, name)
			continue
		}
		entry.Name = name
	}
	return &c, nil
}

// ServerNames returns the names of the `type: server` entries, sorted. It is
// what `catalog list` and `catalog search` enumerate: the only kind this
// slice can import (ADR-0067 §1).
func (c *Catalog) ServerNames() []string {
	var names []string
	for name, entry := range c.Registry {
		if entry.Type == TypeServer {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// Lookup returns the entry registered under name, or false.
func (c *Catalog) Lookup(name string) (*Entry, bool) {
	e, ok := c.Registry[name]
	return e, ok
}

// The catalog's `type` values ADR-0067 reasons about.
const (
	TypeServer = "server"
	TypeRemote = "remote"
	TypePOCI   = "poci"
)
