package access

import (
	"fmt"
	"slices"
)

// ErrNoSuchProfile is returned when a caller addresses a profile name that
// the policy does not define. It is distinct from ErrForbidden on purpose:
// "there is no such profile" and "that profile does not reach this tool" are
// different facts an operator needs told apart, even though the caller is
// told neither (the serving surface maps both to the same opaque refusal).
var ErrNoSuchProfile = fmt.Errorf("%w: no such profile", ErrForbidden)

// Profile is a named containment allowlist a caller addresses at connect
// (design/adr/0069). It is the "profile" that design/adr/0016 deliberately
// folded into "role" and that this later decision brings back as its own
// thing -- not because the fold was wrong for what it solved, but because a
// containment boundary has to be a unit the caller can ADDRESS, and a role,
// being unioned across the caller's groups, is not that.
//
// A profile has the same shape as a role's grant set -- a flat Tools list
// and a per-backend Grants map, matched by [allowlistAllows] -- and
// deliberately nothing else. It carries no group mapping (it binds to no
// caller, so ADR-0008's "no principal registry" is untouched) and no NonRead
// marking (the sensitive-tool class gate still runs against the caller's
// ROLES, never against the profile; a profile cannot turn a read capability
// into an acting one).
//
// A profile only ever NARROWS. The effective authorization of a connection
// that selected profile P is "P allows this tool AND the caller's roles allow
// this tool" -- so a profile can never grant a tool the caller could not
// already call. That is what makes it safe for any caller to select any
// profile, and it is why there is no "who may use this profile" field: the
// caller's own roles are already that answer.
//
// Every method assumes the Profile passed [ValidateProfile]; [NewPolicyWithProfiles]
// guarantees that for any profile the request path can reach.
type Profile struct {
	// Name is how a caller addresses the profile at connect. Matching is
	// exact.
	Name string
	// Tools are the namespaced tool names this profile admits, matched
	// exactly, exactly as [Role.Tools] is.
	Tools []string
	// Grants is the per-backend form, keyed by registered upstream name, with
	// [GrantAll] permitted -- exactly as [Role.Grants], and validated by the
	// same rules.
	Grants map[string][]string
}

// Allows reports whether this profile admits the namespaced tool. It is the
// same match a role uses (see [allowlistAllows]); a profile that matched by a
// different rule than the role it narrows would be a boundary that disagrees
// with the gate behind it.
func (pf Profile) Allows(tool string) bool {
	return allowlistAllows(pf.Tools, pf.Grants, tool)
}

// ValidateProfile reports whether pf is well-formed, with the same structural
// rules a role's name/tools/grants obey -- it is the identical grammar, so it
// is the identical check, differing only in the noun its messages use.
func ValidateProfile(pf Profile) error {
	return validateAllowlist("profile", pf.Name, pf.Tools, pf.Grants)
}

// HasProfile reports whether the policy defines a profile by this name.
//
// The serving surface uses it to refuse an unknown profile at connect rather
// than letting an addressable typo fall back to the caller's full role union
// -- which would reopen the very leak profiles exist to close (ADR-0069).
func (p *Policy) HasProfile(name string) bool {
	_, ok := p.profiles[name]
	return ok
}

// ProfileAdmits reports whether the named profile admits the tool, ignoring
// the caller. It is false for a profile the policy does not define, which is
// the fail-closed answer an unknown profile must get.
//
// It is the narrow half of the profile gate, used where the caller's role
// authorization has ALREADY been decided -- ListTools and Dispatch each run
// Authorize first and this second -- so the two gates are applied once each
// rather than Authorize twice. Where both need deciding together, use
// [Policy.AuthorizeInProfile].
func (p *Policy) ProfileAdmits(profile, tool string) bool {
	pf, ok := p.profiles[profile]
	return ok && pf.Allows(tool)
}

// ProfileNames returns the defined profile names, sorted. For operator
// surfaces and tests; not on the request path.
func (p *Policy) ProfileNames() []string {
	out := make([]string, 0, len(p.profiles))
	for name := range p.profiles {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// AuthorizeInProfile reports whether id may call tool THROUGH the named
// profile, returning nil if allowed and an error wrapping ErrForbidden if
// not.
//
// It is the profile-scoped sibling of [Policy.Authorize] and it is two gates,
// in this order:
//
//  1. the profile must exist and must admit the tool -- the containment
//     boundary; and
//  2. the caller's roles must independently allow the tool -- the same teto
//     [Policy.Authorize] enforces.
//
// Both are required, which is the whole point: the profile narrows, the roles
// cap, and neither can widen the other. A profile that names a tool the
// caller's roles do not grant yields nothing (no escalation by profile
// choice); a role that grants a tool the profile does not name yields nothing
// (no leak past the boundary).
//
// An unknown profile returns ErrNoSuchProfile. It fails closed for the same
// reason the whole package does: a caller addressing a profile nobody defined
// is a caller nobody decided to grant anything, and the safe reading is "no".
func (p *Policy) AuthorizeInProfile(id Identity, profile, tool string) error {
	pf, ok := p.profiles[profile]
	if !ok {
		return fmt.Errorf("%w: %q", ErrNoSuchProfile, profile)
	}
	if !pf.Allows(tool) {
		return fmt.Errorf("%w: %q may not call %q in profile %q", ErrForbidden, id.Subject, tool, profile)
	}
	return p.Authorize(id, tool)
}

// AllowedToolsInProfile is [Policy.AllowedTools] scoped to a profile: the
// members of advertised that id may call AND that the named profile admits,
// sorted and deduplicated.
//
// Filtering the list with the same two gates that decide the call is what
// keeps a profiled list and a profiled dispatch in agreement, exactly as the
// unscoped pair must agree. An unknown profile admits nothing and returns an
// empty list -- the serving surface refuses the connection before it reaches
// here, so this is the fail-closed floor beneath that, not the message the
// caller sees.
func (p *Policy) AllowedToolsInProfile(id Identity, profile string, advertised []string) []string {
	pf, ok := p.profiles[profile]
	if !ok {
		return []string{}
	}
	roles := p.RolesFor(id)
	out := make([]string, 0, len(advertised))
	for _, tool := range advertised {
		if slices.Contains(out, tool) {
			continue
		}
		if !pf.Allows(tool) {
			continue
		}
		for _, r := range roles {
			if r.Allows(tool) {
				out = append(out, tool)
				break
			}
		}
	}
	slices.Sort(out)
	return out
}
