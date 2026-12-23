// Package e2e drives the Gatte web console in a real headless Chrome, end to
// end, against the mock-only `gatte-preview` server (the same in-memory fake
// the console's Go tests use). It is a SEPARATE Go module: chromedp and its
// dependencies never touch the production go.mod, and `go test ./...` /
// govulncheck in CI never see this directory.
//
// It is opt-in by capability: if no Chrome binary is found (as on the Linux CI
// image) every test skips. Set GATTE_E2E=0 to force-skip even where Chrome
// exists. Run it locally with: `cd e2e && go test ./...`.
package e2e

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// previewBin is the compiled `gatte-preview` binary, built once in TestMain.
var previewBin string

// chromePath is the Chrome/Chromium executable found on this host, or "" when
// none is — in which case every test skips.
var chromePath string

func TestMain(m *testing.M) {
	if os.Getenv("GATTE_E2E") == "0" {
		fmt.Fprintln(os.Stderr, "e2e: GATTE_E2E=0, skipping")
		os.Exit(0)
	}
	chromePath = findChrome()
	if chromePath == "" {
		fmt.Fprintln(os.Stderr, "e2e: no Chrome found, skipping (set CHROME_PATH to run)")
		os.Exit(0)
	}
	root, err := repoRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: repo root: %v\n", err)
		os.Exit(1)
	}
	tmp, err := os.MkdirTemp("", "gatte-e2e")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: tempdir: %v\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(tmp)
	previewBin = filepath.Join(tmp, "gatte-preview")
	// Build the real console (preview tag) from the MAIN module — no chromedp
	// involved in the server at all.
	build := exec.Command("go", "build", "-tags", "preview", "-o", previewBin, "./cmd/gatte-preview")
	build.Dir = root
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: build preview: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// findChrome returns a usable Chrome/Chromium path, or "".
func findChrome() string {
	if p := os.Getenv("CHROME_PATH"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	candidates := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
	}
	if runtime.GOOS != "darwin" {
		candidates = append(candidates, "google-chrome", "google-chrome-stable", "chromium", "chromium-browser")
	}
	for _, c := range candidates {
		if strings.ContainsRune(c, os.PathSeparator) {
			if _, err := os.Stat(c); err == nil {
				return c
			}
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// repoRoot is the main module's root: the parent of this e2e module.
func repoRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	root := filepath.Dir(wd) // e2e/ -> repo root
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return "", fmt.Errorf("no go.mod at %s", root)
	}
	return root, nil
}

// preview is one running gatte-preview subprocess and its one-time login URL.
type preview struct {
	cmd      *exec.Cmd
	loginURL string
}

// startPreview launches the preview on an ephemeral loopback port with the
// given extra env (e.g. "GATTE_PREVIEW_FEATURES=intercept"), and parses the
// one-time login URL it prints. One subprocess per test: the login token is
// single-use.
func startPreview(t *testing.T, env ...string) *preview {
	t.Helper()
	cmd := exec.Command(previewBin, "127.0.0.1:0")
	cmd.Env = append(os.Environ(), env...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start preview: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
		}
	})

	loginURL := scanForLogin(t, stdout)
	return &preview{cmd: cmd, loginURL: loginURL}
}

// scanForLogin reads the preview's stdout until the printed login URL appears,
// with a timeout so a server that never comes up fails the test rather than
// hangs.
func scanForLogin(t *testing.T, r io.Reader) string {
	t.Helper()
	type res struct {
		url string
		err error
	}
	ch := make(chan res, 1)
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if i := strings.Index(line, "http://"); i >= 0 && strings.Contains(line, "/login?token=") {
				ch <- res{url: strings.TrimSpace(line[i:])}
				// Drain the rest so the pipe never blocks the child.
				go func() { _, _ = io.Copy(io.Discard, r) }()
				return
			}
		}
		ch <- res{err: errors.New("preview stdout ended before the login URL")}
	}()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("read login URL: %v", got.err)
		}
		return got.url
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for the preview login URL")
		return ""
	}
}

// browse opens a headless Chrome, logs it in via the preview's one-time URL,
// and runs fn with a context rooted at the logged-in session. The returned
// context is cancelled when the test ends.
func browse(t *testing.T, p *preview) context.Context {
	t.Helper()
	allocOpts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(chromePath),
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
	)
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), allocOpts...)
	t.Cleanup(cancelAlloc)
	ctx, cancelCtx := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelCtx)

	// The browser binds to the context of the FIRST Run, so the login must run
	// on the long-lived ctx (not a short-lived child) — otherwise cancelling
	// that child would kill the browser the rest of the test needs. The login
	// URL is single-use: it redirects to the session root and sets the session
	// cookie, so every later nav carries it. The whole suite is bounded by the
	// test's own -timeout.
	if err := chromedp.Do(ctx, chromedp.Navigate(p.loginURL), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("login navigate: %v", err)
	}
	return ctx
}

// clickNav clicks a top-nav link by its visible label and returns the body of
// the page it lands on.
func clickNav(t *testing.T, ctx context.Context, label string) string {
	t.Helper()
	sel := fmt.Sprintf(`//nav//a[normalize-space()=%s]`, xpathLiteral(label))
	run, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := chromedp.Do(run, chromedp.Click(sel), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("click nav %q: %v", label, err)
	}
	return bodyHTML(t, ctx)
}

// expandDetails opens every <details> on the page. In the hash-only Holds
// queue the parked calls render as COLLAPSED <details>, so their Approve/Deny
// buttons are not visible and chromedp will not click them; opening the
// elements first makes the controls interactable. It is a no-op where the
// elements are already open (the interceptor queue).
func expandDetails(t *testing.T, ctx context.Context) {
	t.Helper()
	run, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := chromedp.Run(run, chromedp.Evaluate[bool](
		`(()=>{document.querySelectorAll('details').forEach(d=>{d.open=true});return true})()`)); err != nil {
		t.Fatalf("expand details: %v", err)
	}
}

// bodyHTML returns the current page's body HTML.
func bodyHTML(t *testing.T, ctx context.Context) string {
	t.Helper()
	run, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	html, err := chromedp.Run(run, chromedp.OuterHTML("body"))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return html
}

// xpathLiteral quotes s for use as an XPath string literal, handling embedded
// quotes with concat().
func xpathLiteral(s string) string {
	if !strings.Contains(s, "'") {
		return "'" + s + "'"
	}
	if !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	parts := strings.Split(s, "'")
	var b strings.Builder
	b.WriteString("concat(")
	for i, p := range parts {
		if i > 0 {
			b.WriteString(`, "'", `)
		}
		b.WriteString("'" + p + "'")
	}
	b.WriteString(")")
	return b.String()
}

func mustContain(t *testing.T, where, html string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(html, w) {
			t.Errorf("%s: missing %q", where, w)
		}
	}
}
