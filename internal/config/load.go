package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/bunnyiesart/Gatte/internal/access"
	"github.com/bunnyiesart/Gatte/internal/quota"
)

// Load reads, parses and validates the TOML configuration file at path,
// applying the documented defaults (see [Config.Validate]).
//
// Every error it returns names path, because the process that calls this
// is usually a service manager whose only surface is a log line: "config:
// invalid" without a filename is a message an operator cannot act on when
// the deployment has a shipped example, a staging file and a live one.
//
// A TOML syntax error is wrapped, not reformatted. BurntSushi's
// [toml.ParseError] already renders as "toml: line N: ...", and that line
// number is the single most useful thing in the message -- preserving it
// is worth more than a tidier prefix.
func Load(path string) (*Config, error) {
	return load(path, nil)
}

// ValidateRolesText reports whether the configuration at cfgPath would
// load with text as its roles file, without writing anything
// (design/adr/0050 §2: "a text the configuration load would refuse is
// refused before it is written, with the same message"). It is Load, run
// on the file at cfgPath with text standing in for the file roles_file
// names, so every check a later reload makes -- unknown and repeated keys
// in the roles text, and the whole of Validate over the combined
// configuration -- is made now.
//
// Pre-condition: cfgPath names a configuration with roles_file set; a
// configuration without one is refused, since there is no roles file for
// the text to be. Post-condition: nil means Load would accept the main
// file with these roles; nothing on disk changed either way.
func ValidateRolesText(cfgPath string, text []byte) error {
	if text == nil {
		text = []byte{}
	}
	_, err := load(cfgPath, text)
	return err
}

// rolesDoc is the whole of a roles file: [[role]], [group_to_role] and
// [[preset]] (design/adr/0062), and nothing else -- any other key is refused as unknown, like in the
// main file.
type rolesDoc struct {
	Roles       []Role            `toml:"role"`
	GroupToRole map[string]string `toml:"group_to_role"`
	Presets     []Preset          `toml:"preset"`
}

// load is Load, with rolesText, when not nil, read in place of the file
// roles_file names (ValidateRolesText).
func load(path string, rolesText []byte) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: reading %s: %w", path, err)
	}

	var c Config
	md, err := toml.Decode(string(data), &c)
	if err != nil {
		return nil, fmt.Errorf("config: parsing %s: %w", path, err)
	}

	if err := rejectUnknownKeys(path, md); err != nil {
		return nil, err
	}
	if err := rejectCollapsedMapKeys(path, md, &c); err != nil {
		return nil, err
	}

	rolesPath, err := loadRolesFile(path, md, &c, rolesText)
	if err != nil {
		return nil, err
	}

	if err := c.Validate(); err != nil {
		return nil, &fileInvalidError{path: path, rolesPath: rolesPath, err: err}
	}
	return &c, nil
}

// loadRolesFile resolves roles_file and, when it is set, fills c.Roles and
// c.GroupToRole from it (design/adr/0050 §3). It returns the resolved path,
// "" when roles_file is not set.
//
// The main file may not also carry [[role]] or [group_to_role]: two places
// for the roles would leave a reader of either one wrong about who reaches
// what, and merging them would be a rule an operator has to know. The
// roles file is held to what the main file is held to: an unknown key is
// refused, and so is a key repeated where TOML itself keeps the last value.
func loadRolesFile(path string, md toml.MetaData, c *Config, rolesText []byte) (string, error) {
	if c.RolesFile == "" {
		if rolesText != nil {
			return "", fmt.Errorf("%w: %s: roles_file is not set, so there is no roles file for this text to be", ErrInvalid, path)
		}
		return "", nil
	}
	if strings.TrimSpace(c.RolesFile) != c.RolesFile {
		return "", fmt.Errorf("%w: %s: roles_file %q has leading or trailing whitespace", ErrInvalid, path, c.RolesFile)
	}
	var both []string
	if md.IsDefined("role") {
		both = append(both, "[[role]]")
	}
	if md.IsDefined("group_to_role") {
		both = append(both, "[group_to_role]")
	}
	if md.IsDefined("preset") {
		both = append(both, "[[preset]]")
	}
	if len(both) > 0 {
		return "", fmt.Errorf("%w: %s: roles_file is set, and this file also has %s -- with roles_file the roles and the group mapping live in that file only (design/adr/0050 §3). Move them there, or remove roles_file",
			ErrInvalid, path, strings.Join(both, " and "))
	}
	rolesPath := c.RolesFile
	if !filepath.IsAbs(rolesPath) {
		rolesPath = filepath.Join(filepath.Dir(path), rolesPath)
	}
	if abs, err := filepath.Abs(rolesPath); err == nil {
		rolesPath = abs
	}
	c.RolesFile = rolesPath

	data := rolesText
	if data == nil {
		var err error
		if data, err = os.ReadFile(rolesPath); err != nil {
			return "", fmt.Errorf("config: reading roles_file %s (named by %s): %w", rolesPath, path, err)
		}
	}
	var doc rolesDoc
	rmd, err := toml.Decode(string(data), &doc)
	if err != nil {
		return "", fmt.Errorf("config: parsing roles_file %s: %w", rolesPath, err)
	}
	if err := rejectUnknownKeys(rolesPath, rmd); err != nil {
		return "", err
	}
	c.Roles, c.GroupToRole, c.Presets = doc.Roles, doc.GroupToRole, doc.Presets
	if err := rejectCollapsedMapKeys(rolesPath, rmd, &Config{Roles: doc.Roles}); err != nil {
		return "", err
	}
	return rolesPath, nil
}

// fileInvalidError names the file a [Config.Validate] failure came from.
//
// Validate's error already opens with [ErrInvalid] ("config: invalid"), so
// wrapping it with a "config: <path>: " prefix printed the package prefix
// twice ("config: <path>: config: invalid"). This renders it once, in the
// same "config: invalid: <path>: ..." shape as the other refusals in this
// file, and still unwraps to the original error for errors.Is.
//
// With roles_file set the roles were validated from that file, so the
// prefix names both: a role problem would otherwise send the operator to
// a file that has no roles in it.
type fileInvalidError struct {
	path      string
	rolesPath string
	err       error
}

func (e *fileInvalidError) Error() string {
	where := e.path
	if e.rolesPath != "" {
		where += " (roles from " + e.rolesPath + ")"
	}
	msg := e.err.Error()
	if rest, ok := strings.CutPrefix(msg, ErrInvalid.Error()); ok {
		return ErrInvalid.Error() + ": " + where + ":" + rest
	}
	return "config: " + where + ": " + msg
}

func (e *fileInvalidError) Unwrap() error { return e.err }

// rejectUnknownKeys turns any key present in the file but absent from
// [Config] into an error naming that key.
//
// This is a security control, not tidiness. TOML decoding ignores a key it
// does not recognise, so `require_signd = true` -- one missing letter --
// parses, validates, starts, and serves with signature enforcement off,
// while the file on disk reads as though it were on. The whole class of
// "a security setting quietly failed to apply" is closed by refusing to
// start on a key nobody claimed. The cost is that adding a field to the
// file requires adding it to [Config] first, which is the intended
// direction anyway.
func rejectUnknownKeys(path string, md toml.MetaData) error {
	undecoded := md.Undecoded()
	if len(undecoded) == 0 {
		return nil
	}

	names := make([]string, 0, len(undecoded))
	for _, key := range undecoded {
		names = append(names, key.String())
	}
	slices.Sort(names)

	noun := "unknown key"
	if len(names) > 1 {
		noun = "unknown keys"
	}
	return fmt.Errorf(
		"%w: %s: %s %s -- check the spelling against config.example.toml; "+
			"an unrecognised key is refused rather than ignored, because a "+
			"misspelled security setting that is silently dropped reads as "+
			"though it were applied",
		ErrInvalid, path, noun, strings.Join(names, ", "),
	)
}

// rejectCollapsedMapKeys refuses a file that wrote the same backend twice
// inside one role's `[role.grants]`.
//
// # Why this is not the TOML parser's job here
//
// TOML forbids a duplicate key, and BurntSushi enforces that -- at the top
// level. `name = "a"` twice is a parse error naming the line, and so is a
// group repeated in `[group_to_role]`. Inside a NESTED table it is not:
// verified directly against v1.5.0 rather than assumed, `[role.grants]`
// (and any other sub-table, array-of-tables or otherwise) accepts the
// duplicate and keeps the LAST value, silently. Nesting depth is the
// discriminator, not the destination type.
//
// That leaves `[role.grants]` as the one table in this file where a
// duplicate key survives the parser, which is why it is the only one
// checked here. TestDuplicateGroupMappingIsRefusedByTheDecoder pins the
// sibling half, so that a change in the decoder's behaviour shows up as a
// failing test naming this function rather than as a config that quietly
// stops being checked.
//
// That is the defect class this project exists to close. Written out:
//
//	[role.grants]
//	casemgmt = ["get_case"]
//	casemgmt = ["*"]
//
// loads, and grants every tool of casemgmt. The file reads as though the
// role were held to one tool. Nothing warns. The reverse ordering
// under-grants instead, which is merely an outage, but the ordering above
// is a control the file claims and does not enforce -- so the duplicate is
// refused outright rather than resolved by a rule an operator would have
// to know.
//
// # How a duplicate is detected after the fact
//
// The value is already gone by the time Validate sees the map, so this
// works from [toml.MetaData] instead: Keys reports every key as it was
// WRITTEN, duplicates included. Counting is used rather than ordering,
// because Keys flattens `[[role]]` elements -- two roles each granting
// "casemgmt" legitimately produce `role.grants.casemgmt` twice. So for
// each key path, the number of times it was written is compared against
// the number of places it SURVIVED in the decoded config; more written
// than survived means at least one was overwritten. Ordering within Keys
// is never relied on.
//
// The cost of that robustness is precision: the error names the key that
// was lost, and for a grant it cannot say which `[[role]]` swallowed it.
// It says so rather than guessing.
func rejectCollapsedMapKeys(path string, md toml.MetaData, c *Config) error {
	written := map[string]int{}
	for _, key := range md.Keys() {
		switch {
		case len(key) == 3 && key[0] == "role" && key[1] == "grants":
			written["role.grants."+key[2]]++
		// The same decoder behaviour drops a repeated ARRAY key, so every
		// array key that a reader would take as a control is counted here.
		//
		// signer.trusted_keys is the trust anchor: writing it twice inside
		// [signer] keeps the last list and silently discards the first, so
		// a file that looks like it trusts four keys can be running on one.
		// ADR-0010 moved this list out of the database precisely so it
		// would be reviewable in the config -- losing half of it to a
		// decoder rule nobody sees defeats that.
		//
		// role.tools is the older half of a grant and drops the same way.
		//
		// quota.provider.tools, quota.free_tools and the two oidc
		// discovery lists collapse identically: a dropped quota tool reads
		// as charged but is not, a dropped free_tools entry reads as free
		// but is not, and a dropped oidc list entry silently narrows the
		// advertised discovery metadata. All are refused rather than
		// resolved by a rule no operator can see.
		case len(key) == 2 && key[0] == "role" && key[1] == "tools":
			written["role.tools"]++
		case len(key) == 2 && key[0] == "signer" && key[1] == "trusted_keys":
			written["signer.trusted_keys"]++
		case len(key) == 3 && key[0] == "quota" && key[1] == "provider" && key[2] == "tools":
			written["quota.provider.tools"]++
		case len(key) == 2 && key[0] == "quota" && key[1] == "free_tools":
			written["quota.free_tools"]++
		case len(key) == 2 && key[0] == "oidc" && key[1] == "scopes_supported":
			written["oidc.scopes_supported"]++
		case len(key) == 2 && key[0] == "oidc" && key[1] == "authorization_servers":
			written["oidc.authorization_servers"]++
		}
	}

	survived := map[string]int{}
	for _, r := range c.Roles {
		for backend := range r.Grants {
			survived["role.grants."+backend]++
		}
		// Counting DECLARED, not non-empty: `tools = []` is a real
		// declaration and must count, or a role written that way would
		// look like a dropped key.
		if r.Tools != nil {
			survived["role.tools"]++
		}
	}
	if c.Signer.TrustedKeys != nil {
		survived["signer.trusted_keys"]++
	}
	// One count per provider whose Tools survived as declared, mirroring
	// the role.tools-per-role pattern: a flattened `[[quota.provider]]`
	// writes `quota.provider.tools` once per block, so counting
	// declared-not-nil keeps an intentional `tools = []` from reading as a
	// dropped key.
	for _, p := range c.Quota.Providers {
		if p.Tools != nil {
			survived["quota.provider.tools"]++
		}
	}
	if c.Quota.FreeTools != nil {
		survived["quota.free_tools"]++
	}
	if c.OIDC.ScopesSupported != nil {
		survived["oidc.scopes_supported"]++
	}
	if c.OIDC.AuthorizationServers != nil {
		survived["oidc.authorization_servers"]++
	}

	var lost []string
	for path, n := range written {
		if n > survived[path] {
			lost = append(lost, path)
		}
	}
	if len(lost) == 0 {
		return nil
	}
	slices.Sort(lost)

	noun := "key"
	if len(lost) > 1 {
		noun = "keys"
	}
	return fmt.Errorf(
		"%w: %s: %s written more than once: %s -- TOML's duplicate-key error does not apply inside these tables, "+
			"so the decoder kept only the LAST value and dropped the others without a word. That is refused rather than "+
			"resolved: a `[role.grants]` entry repeated with a wider value (say a named list, then \"*\") reads as a limit "+
			"and would enforce none. Write each key once, with the whole list you mean. "+
			"(Two DIFFERENT [[role]] blocks granting the same backend are fine and are not this error.)",
		ErrInvalid, path, noun, strings.Join(lost, ", "),
	)
}

// ToAccessPolicy converts the configured roles and group mapping into an
// [access.Policy].
//
// The conversion lives here, rather than in the composition root, so that
// cmd/mcp-gateway stays a wiring file: config owns the file format and the
// domain type it maps onto, and nothing in between needs a third opinion.
//
// [access.NewPolicy] repeats some of what [Config.Validate] already
// checked -- duplicate roles, undefined role in a mapping. That
// duplication is deliberate and is not removed: Validate protects the
// operator by reporting every problem in the file at once, while NewPolicy
// protects the domain type from any caller, config or otherwise. Neither
// may assume the other ran.
func (c *Config) ToAccessPolicy() (*access.Policy, error) {
	roles := make([]access.Role, 0, len(c.Roles))
	for _, r := range c.Roles {
		// Clone Tools and Grants so the policy never shares a backing
		// array -- or a map -- with the parsed config. access.NewPolicy
		// clones as well; doing it here too costs nothing and means this
		// function is safe even if that guarantee ever changes.
		//
		// Grants needs both levels copied: a shallow map copy would still
		// share every value slice, so `c.Roles[0].Grants["casemgmt"][0] =
		// "delete_case"` would rewrite the live policy.
		var grants map[string][]string
		if r.Grants != nil {
			grants = make(map[string][]string, len(r.Grants))
			for backend, ids := range r.Grants {
				grants[backend] = slices.Clone(ids)
			}
		}
		// NonRead is carried, not interpreted: the gateway's class gate
		// reads it from the policy on every call (design/adr/0048 Decisão
		// 5), and this is the one conversion both boot (serve.go) and a
		// reload (serve_control.go) go through -- dropping it here would
		// silently widen nothing and silently deny every sensitive tool.
		roles = append(roles, access.Role{Name: r.Name, Tools: slices.Clone(r.Tools), Grants: grants, NonRead: r.NonRead})
	}

	profiles := make([]access.Profile, 0, len(c.Profiles))
	for _, pf := range c.Profiles {
		// Deep-clone Tools and Grants for the same reason the roles are:
		// access.NewPolicyWithProfiles clones too, but doing it here keeps
		// this function safe even if that guarantee ever changes, and a
		// shallow Grants copy would share every value slice (design/adr/0069).
		var grants map[string][]string
		if pf.Grants != nil {
			grants = make(map[string][]string, len(pf.Grants))
			for backend, ids := range pf.Grants {
				grants[backend] = slices.Clone(ids)
			}
		}
		profiles = append(profiles, access.Profile{Name: pf.Name, Tools: slices.Clone(pf.Tools), Grants: grants})
	}

	policy, err := access.NewPolicyWithProfiles(roles, c.GroupToRole, profiles)
	if err != nil {
		return nil, fmt.Errorf("config: building access policy: %w", err)
	}
	return policy, nil
}

// ToQuotaPlan converts the configured accounts into a [quota.Plan].
//
// It lives beside ToAccessPolicy, and is the same shape for the same
// reason: config owns the file format and the domain type it maps onto, so
// cmd/mcp-gateway stays a wiring file with no third opinion in between.
//
// A configuration with no [[quota.provider]] block yields an empty plan,
// not a nil one. That distinction is the whole of how "no account is
// budgeted" is said out loud: an empty plan charges nothing and is wired
// into a Gate like any other, while a nil one would make quota.NewGate
// refuse -- which is what stops "the quota is off" from ever being
// expressible as a field somebody forgot.
//
// [quota.NewPlan] re-validates every provider that [Config.Validate]
// already checked, and the duplication is deliberate for the reason
// ToAccessPolicy gives: Validate protects the operator by reporting every
// problem in the file at once, NewPlan protects the domain type from any
// caller. Neither may assume the other ran.
func (c *Config) ToQuotaPlan() (*quota.Plan, error) {
	providers := make([]quota.Provider, 0, len(c.Quota.Providers))
	for _, p := range c.Quota.Providers {
		providers = append(providers, quota.Provider{
			Name:     p.Name,
			Upstream: p.Upstream,
			Limit:    p.Limit,
			Window:   p.Window,
			// Cloned so the plan never shares a backing array with the
			// parsed file. NewPlan clones too; doing it here costs nothing
			// and keeps this function correct if that ever changes.
			Tools: slices.Clone(p.Tools),
		})
	}

	plan, err := quota.NewPlan(providers, slices.Clone(c.Quota.FreeTools))
	if err != nil {
		return nil, fmt.Errorf("config: building quota plan: %w", err)
	}
	return plan, nil
}
