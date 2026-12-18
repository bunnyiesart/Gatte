//go:build !nofront

package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/bunnyiesart/Gatte/internal/adminapitest"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// withFakeProfileSocket points profileConnect at a running fake's accounts
// client (which skips the root-uid check), so the profile CLI exercises the
// real GET/PUT /v1/roles path over the socket without needing root.
func withFakeProfileSocket(t *testing.T) *adminapitest.Clients {
	t.Helper()
	c := adminapitest.Start(t)
	prev := profileConnect
	profileConnect = func(_ string, _ io.Writer) (*adminapi.Client, context.Context, context.CancelFunc, bool) {
		ctx, cancel := context.WithCancel(context.Background())
		return c.Accounts, ctx, cancel, true
	}
	t.Cleanup(func() { profileConnect = prev })
	return c
}

func runProfile(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := cmdProfile(args, &out, &errb)
	return code, out.String(), errb.String()
}

// TestProfileCLILifecycle drives a profile through the CLI: add, list, edit
// (add/remove tools), show, delete -- each write going through PUT /v1/roles
// and reporting it is not applied yet.
func TestProfileCLILifecycle(t *testing.T) {
	withFakeProfileSocket(t)

	// add
	code, out, errb := runProfile("add", "reader")
	if code != exitOK || !strings.Contains(out, "Created profile reader") || !strings.Contains(out, "mcp-gateway reload") {
		t.Fatalf("add: code=%d out=%q err=%q", code, out, errb)
	}

	// list shows it
	code, out, _ = runProfile("list")
	if code != exitOK || !strings.Contains(out, "reader") {
		t.Fatalf("list after add: code=%d out=%q", code, out)
	}

	// edit: add two tools (the seeded fleet advertises these)
	code, out, errb = runProfile("edit", "-add", "casemgmt.list_cases", "-add", "logsearch.search_relative", "reader")
	if code != exitOK || !strings.Contains(out, "added casemgmt.list_cases") || !strings.Contains(out, "NOT applied") {
		t.Fatalf("edit add: code=%d out=%q err=%q", code, out, errb)
	}

	// show lists them
	code, out, _ = runProfile("show", "reader")
	if code != exitOK || !strings.Contains(out, "casemgmt.list_cases") || !strings.Contains(out, "logsearch.search_relative") {
		t.Fatalf("show: code=%d out=%q", code, out)
	}

	// edit: remove one
	code, out, _ = runProfile("edit", "-remove", "casemgmt.list_cases", "reader")
	if code != exitOK || !strings.Contains(out, "removed casemgmt.list_cases") {
		t.Fatalf("edit remove: code=%d out=%q", code, out)
	}
	code, out, _ = runProfile("show", "reader")
	if code != exitOK || strings.Contains(out, "casemgmt.list_cases") || !strings.Contains(out, "logsearch.search_relative") {
		t.Fatalf("show after remove still has the removed tool: code=%d out=%q", code, out)
	}

	// rm needs -yes
	if code, _, errb = runProfile("rm", "reader"); code != exitCannotRun || !strings.Contains(errb, "-yes") {
		t.Fatalf("rm without -yes: code=%d err=%q", code, errb)
	}
	// rm -yes deletes
	code, out, _ = runProfile("rm", "-yes", "reader")
	if code != exitOK || !strings.Contains(out, "Deleted profile reader") {
		t.Fatalf("rm -yes: code=%d out=%q", code, out)
	}
	code, out, _ = runProfile("list")
	if code != exitOK || strings.Contains(out, "reader") {
		t.Fatalf("profile still listed after rm: code=%d out=%q", code, out)
	}
}

// TestProfileCLIValidateBeforeWrite: a refused edit or a duplicate create
// changes nothing; the roles file the server holds is unchanged.
func TestProfileCLIValidateBeforeWrite(t *testing.T) {
	c := withFakeProfileSocket(t)
	read := func() string {
		rt, err := c.Accounts.GetRoles(context.Background())
		if err != nil {
			t.Fatalf("GetRoles: %v", err)
		}
		return rt.Text
	}

	if code, _, _ := runProfile("add", "p"); code != exitOK {
		t.Fatalf("add p failed")
	}
	seeded := read()

	// An un-namespaced -add is refused by the CLI before any write.
	code, _, errb := runProfile("edit", "-add", "not_namespaced", "p")
	if code != exitProblem || !strings.Contains(errb, "not a namespaced") {
		t.Fatalf("edit with a bad tool: code=%d err=%q", code, errb)
	}
	if read() != seeded {
		t.Fatalf("a refused edit changed the roles file")
	}

	// A duplicate create is refused and the file is unchanged.
	if code, _, errb := runProfile("add", "p"); code != exitProblem || !strings.Contains(errb, "already exists") {
		t.Fatalf("duplicate add: code=%d err=%q", code, errb)
	}
	if read() != seeded {
		t.Fatalf("a refused duplicate create changed the roles file")
	}
}

// TestProfileCLIShowUnknown: show/edit/rm of a missing profile is exit 1.
func TestProfileCLIUnknownProfile(t *testing.T) {
	withFakeProfileSocket(t)
	if code, _, _ := runProfile("show", "ghost"); code != exitProblem {
		t.Errorf("show ghost: code=%d, want 1", code)
	}
	if code, _, _ := runProfile("edit", "-add", "a.b", "ghost"); code != exitProblem {
		t.Errorf("edit ghost: code=%d, want 1", code)
	}
	if code, _, _ := runProfile("rm", "-yes", "ghost"); code != exitProblem {
		t.Errorf("rm ghost: code=%d, want 1", code)
	}
}
