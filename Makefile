.PHONY: require-devtools race-noskip ci nofront cross-vet build test test-race vet lint fmt-check check lab-build lab-probe lab-probe-rest devtools preview-console preview-tui

build:
	go build -o bin/mcp-gateway ./cmd/mcp-gateway

# Builds the four fake upstream MCP servers, the fake REST API and the
# probe (lab/README.md, "Go implementation"). Binaries go to bin/lab/,
# gitignored like bin/ itself.
lab-build:
	@mkdir -p bin/lab
	go build -o bin/lab/casemgmt ./lab/servers/casemgmt
	go build -o bin/lab/logsearch ./lab/servers/logsearch
	go build -o bin/lab/docsearch ./lab/servers/docsearch
	go build -o bin/lab/threatintel ./lab/servers/threatintel
	go build -o bin/lab/restmock ./lab/servers/restmock
	go build -o bin/lab/probe ./lab/probe

# Runs the probe against all four fake servers as real subprocesses (not
# the in-memory transport the unit tests use) -- the actual end-to-end
# credential-injection + leak check, same property WORKFLOW.md Phase 5
# will run against the real gateway.
lab-probe: lab-build
	@for name in casemgmt logsearch docsearch threatintel; do \
		echo "== $$name =="; \
		./bin/lab/probe --tool $${name}_credcheck -- ./bin/lab/$$name || exit 1; \
	done

# The REST counterpart of lab-probe (ADR-0047, ADR-0048): spawns the fake
# REST API as a real subprocess, fetches and ingests its OpenAPI document
# through the adapter's guarded client, signs and serves the entry through
# the real gateway, and proves the four claims an http upstream makes --
# credential injected server-side, never returned to the client or logged,
# masked when the API reflects it, and a sensitive operation refused until
# `tool clear` plus a non-read role. It is a `go test` rather than a binary
# because the adapter refuses loopback and the one test-only allowance for
# it lives in internal/gateway/resthttp's test binary (lab/README.md, "The
# REST probe"). -count=1 so the proof is re-run, never served from cache.
lab-probe-rest:
	go test -count=1 -v -run '^TestLabProbeREST$$' ./internal/gateway/resthttp/

# MOCK-ONLY live preview of the web console for local UI work. This is the one
# approved exception to "never build or run Gatte on the Mac": it runs NO real
# backend. It serves internal/front/gatteweb (the real console) against the
# in-memory fake management API (internal/adminapitest), on loopback. There is
# no way to point it at a real socket, backend, secret or network -- the fake is
# started in-process on a throwaway UNIX socket (see cmd/gatte-preview). It
# watches the source and relaunches on every change, so console CRUD updates as
# you edit. Ctrl-C stops it; open the /login link it prints.
#
# Needs watchexec: `brew install watchexec` (macOS) or see
# https://github.com/watchexec/watchexec#install. Override the address with
# PREVIEW_LISTEN (loopback only), e.g. make preview-console PREVIEW_LISTEN=127.0.0.1:9000
PREVIEW_LISTEN ?= 127.0.0.1:8099
preview-console:
	@command -v watchexec >/dev/null 2>&1 || { \
		echo "preview-console needs watchexec. Install it: brew install watchexec"; \
		echo "or see https://github.com/watchexec/watchexec#install"; exit 1; }
	watchexec -r -e go,html,css \
		--watch internal/front/gatteweb --watch internal/adminapitest \
		--watch cmd/gatte-preview --watch pkg/adminapi --watch pkg/frontkit \
		-- go run -tags preview ./cmd/gatte-preview $(PREVIEW_LISTEN)

# MOCK-ONLY run of the terminal console (internal/front/gattetui) against the
# same in-memory fake, under the same approved exception as preview-console: no
# real backend, socket, secret or network, and no flag to point it at one (see
# cmd/gatte-preview-tui). ARGS=-gallery prints every screen and state as text
# and exits; ARGS=-read-only runs it as `tui` without -manage-users.
preview-tui:
	go run -tags preview ./cmd/gatte-preview-tui $(ARGS)

# End-to-end console tests in a real headless Chrome (e2e/, a SEPARATE Go
# module so chromedp never touches the production go.mod or CI). Mac/dev-only:
# it drives a mock-only gatte-preview subprocess and SKIPS where no Chrome is
# found. Not part of `make check`/CI. See e2e/README.md.
.PHONY: e2e
e2e:
	cd e2e && go test ./... $(ARGS)

# -count=1 disables go test's result cache for the whole run. Required for
# internal/fitness to be trustworthy -- see the comment in
# internal/fitness/fitness_test.go for the confirmed caching gap that
# motivates this; a bare `go test ./...` can report a stale pass.
#
# `sops`, `age` and `age-keygen` are runtime prerequisites, not Go module
# dependencies (design/adr/0005-shell-out-to-sops-cli.md), so the tests
# that need them SKIP rather than fail. A plain `make test` on a machine
# without them prints `ok` for every package while silently proving less.
#
# Two packages are affected, not one:
#
#   internal/vault/sopsage -- TestResolveThenSpawnDoesNotLeak, which
#     WORKFLOW.md Phase 2 calls the single most important test in the
#     project: the end-to-end proof that a resolved secret never reaches an
#     upstream process's client.
#
#   cmd/mcp-gateway -- five tests in serve_test.go, because buildServer
#     wires the *real* adapters and so needs a real sops-encrypted fixture.
#     Measured: buildServer goes from 0.0% to 90.1% statement coverage
#     depending on nothing but whether sops is on PATH, and both runs say
#     `ok`. What is lost includes TestBuildServer_AuthSeamIsWired -- the
#     only test that authentication is wired into the server at all -- and
#     TestBuildServer_UnreadableRegistryIsFatal, the only boot-level test
#     of ADR-0004's fail-closed rule.
#
# So the banner below names both, and treats the common case specifically:
# `make devtools` installs into $(go env GOPATH)/bin, which is frequently
# not on PATH, and the resulting failure looks identical to not having
# installed them at all. The `test` target prepends that directory to PATH
# itself -- installing them should be enough.
GOPATH_BIN := $(shell go env GOPATH)/bin

test: export PATH := $(GOPATH_BIN):$(PATH)
test:
	@missing=""; \
	for tool in sops age age-keygen; do \
		command -v $$tool >/dev/null 2>&1 || missing="$$missing $$tool"; \
	done; \
	if [ -n "$$missing" ]; then \
		echo "############################################################"; \
		echo "# WARNING: not on PATH:$$missing"; \
		echo "# (already searched $(GOPATH_BIN))"; \
		echo "#"; \
		echo "# These tests will SKIP, not fail:"; \
		echo "#"; \
		echo "#   internal/vault/sopsage"; \
		echo "#     TestResolveThenSpawnDoesNotLeak -- the end-to-end proof"; \
		echo "#     that a resolved secret never leaks to an upstream's"; \
		echo "#     client. WORKFLOW.md Phase 2: the single most important"; \
		echo "#     test in this project."; \
		echo "#"; \
		echo "#   cmd/mcp-gateway (serve_test.go, wiring_test.go and more;"; \
		echo "#     make ci counts them and fails instead of skipping)"; \
		echo "#     buildServer drops from 90.1% to 0.0% coverage. Lost:"; \
		echo "#     TestBuildServer_AuthSeamIsWired (the only test that"; \
		echo "#     authentication is wired at all), and"; \
		echo "#     TestBuildServer_UnreadableRegistryIsFatal (the only"; \
		echo "#     boot-level test of ADR-0004 fail-closed). Also"; \
		echo "#     MetadataIsServedUnauthenticated,"; \
		echo "#     OneUnavailableUpstreamIsNotFatal, RunShutsDownCleanly."; \
		echo "#     Plus DeliversAVaultSecretToARealBackend -- the ONLY"; \
		echo "#     proof that a value in the sops file reaches a backend"; \
		echo "#     process through this binary's own composition root."; \
		echo "#     Plus, since ADR-0020/0021, the only two process-level"; \
		echo "#     proofs that the maintenance loop does what those ADRs"; \
		echo "#     claim: RefreshLoopReconcilesTheRegistry (a registry"; \
		echo "#     change reaches a running gateway) and"; \
		echo "#     HeartbeatIsEmittedOnEveryRound (the alert on missing"; \
		echo "#     heartbeats would fire for a live gateway without it)."; \
		echo "#"; \
		echo "# A green 'make test' below does NOT mean any of that was"; \
		echo "# verified. Fix with:  make devtools"; \
		echo "############################################################"; \
	fi
	go test -count=1 ./...

# test-race is `test` under the race detector, and it is a SEPARATE target
# on purpose: -race roughly triples the suite's runtime, and a gate people
# stop running is a gate that protects nothing.
#
# It exists because `make check` never ran it, and that is how a data race
# survived in the most important test in this project. internal/vault/sopsage
# TestResolveThenSpawnDoesNotLeak read the JSON-RPC transcript and the
# subprocess's stderr while the SDK's background reader was still writing
# into them -- three warnings on every run once anyone looked.
#
# The cost was never flakiness. A racy read can observe a buffer that has not
# finished filling, so the failure mode was a FALSE NEGATIVE on the claim
# this whole project exists to make: the test passing because the bytes had
# not landed rather than because the secret was absent. It is worth saying
# that plainly here, because the next person deciding whether this target is
# worth three minutes should know what the last three minutes bought.
#
# Whether this belongs inside `check` is a deployment-speed judgement and is
# deliberately left to whoever owns the build, not assumed here.
#
# # Why this uses `export PATH` and `lint` cannot
#
# Two targets a few lines apart are written differently on purpose, and the
# difference is not style. Do not normalise them.
#
# GNU make 3.81 execs a recipe line DIRECTLY, without a shell, when the line
# has no shell metacharacters -- and that direct exec resolves the program
# against make's own PATH, not the target-specific one. So the rule is about
# which program the recipe NAMES:
#
#   names a program already on the system PATH (go)      -> `target: export
#     PATH := ...` works. The export still reaches the child process
#     environment, which is where the tests look up sops and age.
#   names a tool that lives in GOPATH_BIN (staticcheck,  -> it does NOT. make
#     errcheck, gosec)                                      cannot find the
#     program to exec in the first place. That is what LINT_ENV is for.
#
# Measured, not reasoned: with GOPATH/bin off the PATH, the `export` form of
# lint fails with `make: staticcheck: No such file or directory` -- make
# itself reporting, not a shell -- while `gosec ... || true` on the next line
# succeeds, because `||` forces a shell into existence.
test-race: export PATH := $(GOPATH_BIN):$(PATH)
test-race:
	go test -race -count=1 ./...

# devtools installs the external, non-Go-module tools this project's own
# code shells out to (design/adr/0005-shell-out-to-sops-cli.md) into
# $(GOPATH_BIN). Run once per dev machine/CI image. `make test` searches
# that directory whether or not it is on your PATH; a bare `go test ./...`
# does not, so put it on PATH anyway if you run go test directly.
#
# Note this installs @latest, so the version here drifts ahead of the
# minimum pinned in deploy/freebsd-jail.md ("sops version").
devtools:
	go install github.com/getsops/sops/v3/cmd/sops@latest
	go install filippo.io/age/cmd/age@latest
	go install filippo.io/age/cmd/age-keygen@latest
	go install honnef.co/go/tools/cmd/staticcheck@latest
	go install github.com/kisielk/errcheck@latest
	go install github.com/securego/gosec/v2/cmd/gosec@latest

vet:
	go vet ./...

# lint runs the three analyses `go vet` does not: staticcheck for
# correctness and simplification, errcheck for errors dropped on the floor,
# gosec for the security patterns.
#
# # Why each exclusion below exists, rather than a blanket -disable
#
# A linter whose output is mostly noise gets ignored, and then it protects
# nothing. Each exclusion here names the convention it encodes, so a future
# reader can disagree with the specific reason rather than with a wall of
# suppressed rule ids.
#
#   errcheck, fmt.Fprint*  -- writing to stdout/stderr. There is nothing a
#     CLI can do about a failed write to the terminal it is reporting
#     through, and checking it would double the size of every command body.
#     315 of the 325 findings were this one pattern.
#   errcheck, -ignoretests -- a t.Cleanup(func(){ db.Close() }) has no
#     caller to return an error to. Production Close() on a WRITE path is
#     different and is NOT excluded: internal/audit/jsonl.FileSink.Close
#     returns its error and callers check it, which is the case that
#     matters, because a dropped Close there loses buffered audit records.
#   gosec G104           -- the same unchecked-error class errcheck already
#     reports, with different framing. Reported once is enough.
#
# gosec's remaining findings are NOT excluded and NOT currently zero. They
# are the shape of this program and each has a named mitigation:
#   G204 internal/gateway/stdio  -- the gateway's entire purpose is
#     spawning backends named by a registry entry. The mitigation is that
#     the entry is Ed25519-signed and verified at Connect before any dial
#     (ADR-0006, ADR-0010); the signature is what makes the input untainted.
#   G204 internal/vault/sopsage  -- shelling out to sops, ADR-0005.
#   G304 x5                      -- opening the file a path flag names.
#   G101 internal/vault          -- the Secret type, flagged on its name.
#   G115 internal/signer         -- uint64(len(v)) in the canonical
#     encoding; a negative length does not exist.
#
# Left visible rather than suppressed on purpose: each is a place where a
# real control is what makes an otherwise-dangerous pattern safe, and a
# reader running this should see them and go check that the control is
# still there.
# `make devtools` installs all six tools into $(GOPATH_BIN), which is not on
# every shell's PATH -- so lint has to find them the same way `test` does.
#
# But NOT the same way `test` writes it. A target-specific
# `lint: export PATH := ...` looks right and silently does not work here:
# GNU make 3.81 (what macOS ships) execs a recipe line DIRECTLY, without a
# shell, when the line contains no shell metacharacters, and that direct
# exec resolves the program against make's own PATH rather than the
# target-specific one. So `staticcheck ./...` stays "No such file or
# directory" while `gosec ... || true` on the next line works, because the
# `||` forces a shell. `test` gets away with the export because the program
# it names -- `go` -- is already on PATH, and the export only has to reach
# the tests as a child environment variable.
#
# Prefixing each line puts a `=` in it, which forces the shell, and makes
# the lookup explicit rather than dependent on how make chose to spawn it.
LINT_ENV := PATH="$(GOPATH_BIN):$$PATH"

lint:
	$(LINT_ENV) staticcheck ./...
	$(LINT_ENV) errcheck -exclude .errcheck-exclude -ignoretests ./...
	$(LINT_ENV) gosec -quiet -exclude=G104 -exclude-dir=lab ./... || true

fmt-check:
	@out="$$(gofmt -l .)"; \
	if [ -n "$$out" ]; then \
		echo "gofmt needs to be run on:"; echo "$$out"; exit 1; \
	fi

# test-race is IN, by the operator's decision on 12 Sep 2026. It triples the
# suite's runtime and that is the price of the gate being able to see a class
# of bug it was blind to -- a data race in the credential leak test survived
# because nothing here ran the detector, and its failure mode was a false
# negative on this project's central security claim, not a flaky test.
#
# `test` still runs too, and deliberately: -race changes scheduling, so a
# plain run is the one that matches how the binary actually executes.
check: fmt-check vet lint test test-race build

# require-devtools refuses to run when the tools the vault proofs shell out
# to are missing (CLOSEOUT.md Track 4, closed 28 Sep 2026: "fail loudly").
# Without them those tests SKIP and the suite still says ok -- the vault
# leak proof and the only test that authentication is wired at all among
# them.
require-devtools: export PATH := $(GOPATH_BIN):$(PATH)
require-devtools:
	@missing=""; \
	for tool in sops age age-keygen; do \
		command -v $$tool >/dev/null 2>&1 || missing="$$missing $$tool"; \
	done; \
	if [ -n "$$missing" ]; then \
		echo "ERROR: required tools not on PATH:$$missing (already searched $(GOPATH_BIN))"; \
		echo "Refusing to run: without them the vault proofs SKIP and the suite reports ok."; \
		echo "Fix with:  make devtools"; \
		exit 1; \
	fi

# race-noskip is test-race that also fails on any skipped test, and names
# them. The count comes from the run, never from a document.
race-noskip: export PATH := $(GOPATH_BIN):$(PATH)
race-noskip:
	@log="$$(mktemp "$${TMPDIR:-/tmp}/gatte-race.XXXXXX")"; \
	go test -race -count=1 -v ./... >"$$log" 2>&1; rc=$$?; \
	grep -E '^(FAIL|panic:)|^--- FAIL|WARNING: DATA RACE' "$$log"; \
	if [ $$rc -ne 0 ]; then echo "race-noskip: go test failed (log: $$log)"; exit $$rc; fi; \
	skips="$$(grep -E -- '--- SKIP' "$$log")"; \
	if [ -n "$$skips" ]; then \
		echo "race-noskip: $$(printf '%s\n' "$$skips" | wc -l | tr -d ' ') test(s) SKIPPED (log: $$log):"; \
		echo "$$skips"; exit 1; \
	fi; \
	rm -f "$$log"; echo "race-noskip: all packages ok, no data race, no skipped test"

# nofront is the binary without any web front (design/adr/0040 §6): it
# must build, vet and pass the command's tests, including the one that says
# `ui` is absent. The serve, admin and CLI tests run again under the tag.
nofront: export PATH := $(GOPATH_BIN):$(PATH)
nofront:
	go vet -tags nofront ./...
	go build -tags nofront -o /dev/null ./cmd/mcp-gateway
	go test -count=1 -tags nofront ./cmd/mcp-gateway/

# cross-vet type-checks the build-tagged peer-credential code for the
# systems it is written for, from whatever host runs the gate: a Linux-only
# file that does not compile would otherwise be found on the jail host.
cross-vet:
	GOOS=linux GOARCH=amd64 go vet ./...
	GOOS=linux GOARCH=386 go vet ./internal/peercred/
	GOOS=freebsd GOARCH=amd64 go vet ./...
	GOOS=darwin GOARCH=arm64 go vet ./internal/peercred/

# ci is check with skips turned into failures. Use it in a pipeline; use
# check at a desk.
ci: require-devtools fmt-check vet lint build nofront cross-vet race-noskip
	@echo "ci: fmt, vet, lint, build, the nofront build, cross-vet and the full suite under -race passed, with no test skipped."
