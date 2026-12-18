//go:build nofront

// Operator Console -- "profile" in a binary built without a front. Editing the
// roles file in place (preserving its comments, design/adr/0009) is the
// pkg/frontkit capability the web console, the TUI and this CLI all share, and
// a -tags nofront build drops it. The gateway, the management API and the other
// CLI commands are still here.

package main

import (
	"fmt"
	"io"
)

func cmdProfile(_ []string, _, stderr io.Writer) int {
	fmt.Fprint(stderr, "This mcp-gateway was built without a front (-tags nofront): the profile editor is not in it.\n"+
		"Edit the [[profile]] blocks in the roles file by hand, then run `mcp-gateway reload`.\n")
	return exitCannotRun
}
