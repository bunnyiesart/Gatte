# e2e — headless-Chrome console tests

End-to-end tests that drive the Gatte web console in a **real headless Chrome**,
through the same mock-only `gatte-preview` server the console's Go tests use.

This is a **separate Go module** on purpose: `chromedp` and its dependencies
never enter the production `go.mod`/`go.sum`, and `go test ./...`, `make lint`,
`make nofront` and `govulncheck` in CI never compile or scan this directory.

## What it covers

- `TestConsole_DefaultWalkthrough` — login, the servers list, the hash-only
  Holds queue (Approve reaches the backend and clears the queue), the Users tab
  and Help.
- `TestConsole_InterceptorMode` — the Holds tab in interceptor mode: inspect a
  parked call's plaintext arguments, edit and forward it, drop another, and see
  the queue empty.

## Running it

```sh
make e2e              # from the repo root
# or:
cd e2e && go test ./...
```

It is **opt-in by capability**: if no Chrome/Chromium binary is found (as on the
Linux CI image) every test **skips**. It is Mac/dev-only and never runs in CI.

- Point it at a specific browser with `CHROME_PATH=/path/to/chrome`.
- Force-skip even where Chrome exists with `GATTE_E2E=0`.
- On macOS it auto-detects `Google Chrome` / `Chromium` under `/Applications`.

The server it drives is `cmd/gatte-preview` (build tag `preview`), which serves
the whole console against an in-memory fake over a throwaway UNIX socket — no
real backend, secret, TLS or network. The suite sets `GATTE_PREVIEW_FEATURES`
to preview feature-gated states (e.g. `intercept` for the interceptor mode).
