package frontkit

// A surgical reader and editor for the [[profile]] blocks of the roles file,
// for the Profiles section of a front (design/adr/0069). It is the profile
// counterpart of roles.go and follows the same rule: the file is reviewed,
// versioned TOML whose comments are load-bearing (design/adr/0009), so this
// never regenerates it. It reads just enough to draw the profile x tool matrix
// and writes by splicing one entry, leaving every comment and untouched byte
// as it was.
//
// A profile is simpler than a role: it has no non_read marking and no group
// mapping (design/adr/0069). It is a named allowlist with the same two forms a
// role's grant set has -- a flat `tools` list and a per-backend
// [profile.grants] map -- so the low-level line and array helpers in roles.go
// are reused unchanged; only the block headers differ. The backend's own
// validation (PutRoles over the whole file) stays the authority that refuses a
// bad edit before it is stored.

import (
	"fmt"
	"strings"
)

// ProfileBlock is one [[profile]] as the file holds it: its parsed allowlist
// and the line indices a surgical edit needs. Line indices are into the file
// split on "\n"; an absent part is -1.
type ProfileBlock struct {
	Name   string
	Tools  []string            // flat `tools`, namespaced "server.tool", matched exactly
	Grants map[string][]string // [profile.grants]: backend -> ids ("*" = every tool)

	start, end    int // [start,end) lines of the whole [[profile]] block
	nameLine      int
	toolsKeyLine  int
	grantsHdrLine int
	grantsEnd     int // first line after the [profile.grants] subtable
	grantsKeyLine map[string]int
}

// ParseProfiles reads every [[profile]] in text, mirroring ParseRoles. It
// tracks only enough state to attribute a `key = value` line to a profile, to
// its [profile.grants], or to neither.
func ParseProfiles(text string) []ProfileBlock {
	lines := strings.Split(text, "\n")
	var blocks []ProfileBlock
	cur := -1
	inGrants := false
	closeCur := func(at int) {
		if cur >= 0 {
			blocks[cur].end = at
			if blocks[cur].grantsHdrLine >= 0 && blocks[cur].grantsEnd < 0 {
				blocks[cur].grantsEnd = at
			}
		}
	}
	for i := 0; i < len(lines); i++ {
		t := stripComment(strings.TrimSpace(lines[i]))
		if strings.HasPrefix(t, "[") {
			switch {
			case t == "[[profile]]":
				closeCur(i)
				blocks = append(blocks, ProfileBlock{
					start: i, end: len(lines), nameLine: -1,
					toolsKeyLine: -1, grantsHdrLine: -1, grantsEnd: -1,
					Grants: map[string][]string{}, grantsKeyLine: map[string]int{},
				})
				cur = len(blocks) - 1
				inGrants = false
			case cur >= 0 && t == "[profile.grants]":
				blocks[cur].grantsHdrLine = i
				inGrants = true
			default:
				closeCur(i)
				cur = -1
				inGrants = false
			}
			continue
		}
		if cur < 0 {
			continue
		}
		key, afterEq, ok := cutKey(lines[i])
		if !ok {
			continue
		}
		_, closeLine, isArr := arraySpan(lines, i, afterEq)
		end := i
		if isArr {
			end = closeLine
		}
		if inGrants {
			blocks[cur].Grants[key] = parseArray(lines, i, afterEq)
			blocks[cur].grantsKeyLine[key] = i
		} else {
			switch key {
			case "name":
				blocks[cur].Name = scalarString(lines[i][afterEq:])
				blocks[cur].nameLine = i
			case "tools":
				blocks[cur].Tools = parseArray(lines, i, afterEq)
				blocks[cur].toolsKeyLine = i
			}
		}
		i = end
	}
	if cur >= 0 && blocks[cur].grantsHdrLine >= 0 && blocks[cur].grantsEnd < 0 {
		blocks[cur].grantsEnd = blocks[cur].end
	}
	return blocks
}

// FindProfile returns the first block named profile.
func FindProfile(blocks []ProfileBlock, profile string) (ProfileBlock, bool) {
	for _, b := range blocks {
		if b.Name == profile {
			return b, true
		}
	}
	return ProfileBlock{}, false
}

// Cover reports how the profile admits server.tool. A profile has no sensitive
// gate, so a tool is covered by any grant that reaches it: a flat name, an
// explicit grant id, or a "*" grant over its backend. Revocable is false for a
// "*" grant, which cannot be edited one tool at a time.
func (b ProfileBlock) Cover(server, tool string) Coverage {
	ns := server + "." + tool
	for _, t := range b.Tools {
		if t == ns {
			return Coverage{Covered: true, How: "explicit", Revocable: true}
		}
	}
	ids := b.Grants[server]
	for _, id := range ids {
		if id == GrantAll {
			return Coverage{Covered: true, How: "wildcard", Revocable: false}
		}
	}
	for _, id := range ids {
		if id == tool {
			return Coverage{Covered: true, How: "grant", Revocable: true}
		}
	}
	return Coverage{}
}

// ---- surgical writers. Each returns the new file text and a status; the text
// is handed to PutRoles, which validates it before it is stored.

// AddToolToProfile adds tool id `tool` to the [profile.grants] of `server`,
// the act that lets a profile admit one tool. It mirrors GrantSafeTool: into
// an existing grant list, or a new "server" key under an existing
// [profile.grants], or a new [profile.grants] at the end of the block.
func AddToolToProfile(text, profile, server, tool string) (string, SpliceStatus) {
	lines := strings.Split(text, "\n")
	b, ok := FindProfile(ParseProfiles(text), profile)
	if !ok {
		return text, SpliceNoProfile
	}
	for _, id := range b.Grants[server] {
		if id == GrantAll {
			return text, SpliceWildcard
		}
		if id == tool {
			return text, SpliceAlready
		}
	}
	// A tool already named in the flat `tools` list is admitted; adding it to
	// grants too would be a redundant second entry.
	if b.Cover(server, tool).Covered {
		return text, SpliceAlready
	}
	if keyLine, has := b.grantsKeyLine[server]; has {
		_, afterEq, _ := cutKey(lines[keyLine])
		return joinAfter(addElem(lines, keyLine, afterEq, tool)), SpliceChanged
	}
	entry := fmt.Sprintf("%q = [%q]", server, tool)
	if b.grantsHdrLine >= 0 {
		return joinAfter(splice(lines, b.grantsHdrLine+1, nil, []string{entry})), SpliceChanged
	}
	at := lastMeaningful(lines, b.start, b.end) + 1
	return joinAfter(splice(lines, at, nil, []string{"[profile.grants]", entry})), SpliceChanged
}

// RemoveToolFromProfile removes server.tool from the profile: from the flat
// `tools` if it is named there, else the id from the [profile.grants] of
// server. A tool reached only by a "*" grant cannot be removed one at a time
// (SpliceWildcard).
func RemoveToolFromProfile(text, profile, server, tool string) (string, SpliceStatus) {
	lines := strings.Split(text, "\n")
	b, ok := FindProfile(ParseProfiles(text), profile)
	if !ok {
		return text, SpliceNoProfile
	}
	ns := server + "." + tool
	for _, t := range b.Tools {
		if t == ns {
			_, afterEq, _ := cutKey(lines[b.toolsKeyLine])
			out, found, emptied := removeElem(lines, b.toolsKeyLine, afterEq, ns)
			if !found {
				return text, SpliceAlready
			}
			if emptied {
				out = dropArrayLine(out, b.toolsKeyLine, afterEq)
			}
			return joinAfter(out), SpliceChanged
		}
	}
	ids := b.Grants[server]
	hasWildcard, hasTool := false, false
	for _, id := range ids {
		switch id {
		case GrantAll:
			hasWildcard = true
		case tool:
			hasTool = true
		}
	}
	if hasTool {
		keyLine := b.grantsKeyLine[server]
		_, afterEq, _ := cutKey(lines[keyLine])
		out, found, emptied := removeElem(lines, keyLine, afterEq, tool)
		if !found {
			return text, SpliceAlready
		}
		if emptied {
			out = dropArrayLine(out, keyLine, afterEq)
		}
		return joinAfter(out), SpliceChanged
	}
	if hasWildcard {
		return text, SpliceWildcard
	}
	return text, SpliceAlready
}

// NewProfile adds an empty [[profile]] named name. The profile admits nothing
// until tools are added to it. It is placed after the last [[profile]] (or at
// the end of the file when there is none), so the profile section stays
// together, and every existing byte is left as it was.
func NewProfile(text, name string) (string, SpliceStatus) {
	if !plainName(name) {
		return text, SpliceBadName
	}
	if unsupportedProfileLayout(text) {
		return text, SpliceUnsupported
	}
	blocks := ParseProfiles(text)
	if _, exists := FindProfile(blocks, name); exists {
		return text, SpliceProfileExists
	}
	block := []string{"[[profile]]", "name = " + quote(name)}
	lines := strings.Split(text, "\n")
	if len(blocks) > 0 && blocks[len(blocks)-1].end < len(lines) {
		return joinAfter(insertBefore(lines, profileTail(lines, blocks[len(blocks)-1]), block)), SpliceChanged
	}
	return appendBlock(text, block), SpliceChanged
}

// DeleteProfile removes the whole [[profile]] block named name, including its
// trailing comments (they are the profile's, design/adr/0009) and one blank
// line left behind, so deleting a profile leaves no orphaned comment or double
// gap. Roles have no delete; a profile is a containment recorte an operator
// composes and discards, so it does.
func DeleteProfile(text, name string) (string, SpliceStatus) {
	if unsupportedProfileLayout(text) {
		return text, SpliceUnsupported
	}
	lines := strings.Split(text, "\n")
	b, ok := FindProfile(ParseProfiles(text), name)
	if !ok {
		return text, SpliceNoProfile
	}
	end := profileTail(lines, b)
	// Also take one blank line directly after the block, so removing it does
	// not leave a double blank where the block used to be.
	if end < len(lines) && strings.TrimSpace(lines[end]) == "" {
		end++
	}
	out := splice(lines, b.start, lines[b.start:end], nil)
	return joinAfter(out), SpliceChanged
}

// profileTail is where the block following profile b ends: after every line of
// b, its trailing comments included (they are b's, design/adr/0009), but before
// a run of comment lines that sits directly on the next header, which belongs
// to that header. It mirrors roleTail.
func profileTail(lines []string, b ProfileBlock) int {
	last := lastMeaningful(lines, b.start, b.end)
	at := b.end
	for at-1 > last && strings.HasPrefix(strings.TrimSpace(lines[at-1]), "#") {
		at--
	}
	return at
}

// unsupportedProfileLayout reports whether text writes a [[profile]] or
// [profile.grants] in a form this line reader does not follow -- a header with
// spaces or quotes inside the brackets, or an inline/dotted top-level
// `profile` key. TOML reads these; this editor would misplace a new entry. It
// mirrors unsupportedLayout for the profile headers.
func unsupportedProfileLayout(text string) bool {
	canonical := map[string]string{
		"[[profile]]":      "[[profile]]",
		"[profile.grants]": "[profile.grants]",
	}
	inHeaderless := true
	for _, l := range strings.Split(text, "\n") {
		t := stripComment(strings.TrimSpace(l))
		if strings.HasPrefix(t, "[") {
			inHeaderless = false
			norm := strings.NewReplacer(" ", "", "\t", "", `"`, "", "'", "").Replace(t)
			if want, known := canonical[norm]; known && t != want {
				return true
			}
			continue
		}
		raw, _, isKey := strings.Cut(t, "=")
		if !isKey || t == "" {
			continue
		}
		if inHeaderless {
			bare := strings.Trim(strings.SplitN(strings.TrimSpace(raw), ".", 2)[0], `"' `)
			if bare == "profile" {
				return true
			}
		}
	}
	return false
}
