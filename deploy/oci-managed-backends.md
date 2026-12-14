# Serving the SOC backends as Gatte-managed `oci` containers

This runbook puts the four SOC backends — `graylog`, `iris`, `swiss`,
`opensearch` — behind the gateway using the **`oci`** transport: the gateway
runs and manages each one as a rootless podman container, isolated and hardened,
with the credentials staying in the gateway's own vault by name. This is the
direction `design/adr/0065` records, revising the `remote`-HTTP direction of
`design/adr/0064` for these four backends. `remote` stays only for an MCP a
third party actually hosts.

It does not change any Gatte code. The `oci` transport (`design/adr/0028`), its
hardening (`design/adr/0034`), the digest-pinned signature (`0028` §C) and the
per-tool quarantine already exist. The work here is deployment: a host with
rootless podman, one image per backend pinned by digest, the secret in the
vault, a signature, and tool approval.

The addresses and image names below are stand-ins (see `deploy/README.md`,
"The addresses in these files are stand-ins"). Substitute your own.

## What this does and does not need

- **A host that runs the `mcp-gateway` binary with rootless podman** available
  to the gateway's service account. The **published Gatte image ships no
  podman** and runs no container, on purpose (`design/adr/0049`/`0050`), so the
  `oci` path is not the published image as it ships today: serve these backends
  on a host that runs the binary (see `deploy/gateway-serve.md`) with podman set
  up for the gateway's user. Registering an `oci` backend from the web console
  appears only when podman is on the host's PATH; otherwise register it in the
  terminal, as below (`design/adr/0059`: the console's "Add" registers `oci` and
  `remote` too, narrowing `0050`'s "Não cobre").
- **One container image per backend**, built to the image contract of
  `design/adr/0028` §B (base pinned by digest, non-root user, read-only root,
  no credential in a layer or build-arg, an `ENTRYPOINT` that speaks MCP over
  stdio and nothing else, dependencies locked by hash, provenance labels),
  pinned by digest. Building and publishing those images is one-time work per
  backend repository and is out of scope here.

## 0. Prerequisites on the gateway host

The `oci` transport runs `podman run --rm` rootless under the gateway's user.
cgroup v2 must delegate `memory`, `pids` and `cpu` to that user, or the
hardened wrapper's limits make the container fail to start and the upstream
never dials (`design/adr/0034`, Consequências).

```sh
# As the gateway's service account (mcpgw here):
cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers
# must list: cpu memory pids
# if not, add a drop-in to user@.service:  Delegate=cpu memory pids
```

`mcp-gateway check -config "$CFG"` reports whether podman is on PATH for every
registered `oci` backend.

## 1. Pull the image and read its digest

Do this per backend. The image must be pinned by an exact digest — a tag is
refused, because the signature covers the digest and a tag can be repointed at
other bytes (`design/adr/0028` §C).

```sh
sudo -u mcpgw podman pull ghcr.io/example/graylog-mcp:1.0
sudo -u mcpgw podman inspect --format '{{index .RepoDigests 0}}' ghcr.io/example/graylog-mcp:1.0
# -> ghcr.io/example/graylog-mcp@sha256:<64 hex>
```

## 2. Put each backend's secret in the vault, by name

The credential goes into the sops+age vault under a NAME; the registry and the
logs only ever refer to it by that name, and the gateway resolves it in memory
at container spawn (`design/adr/0003`, `0028` §D). The plaintext is created
owner-only and shredded as soon as it is encrypted.

```sh
umask 077
vi secrets.json      # {"GRAYLOG_TOKEN":"...", "IRIS_API_KEY":"...", "OPENSEARCH_PASSWORD":"...", "SWISS_VT_KEY":"...", ...}
R=$(sudo age-keygen -y /usr/local/etc/mcp-gateway/age.key)        # the public recipient
sops --encrypt --age "$R" --input-type json --output-type json secrets.json |
  sudo tee /usr/local/etc/mcp-gateway/secrets.enc.json >/dev/null
shred -u secrets.json                                             # FreeBSD: rm -P
```

On a host where `[admin] console_manages = true`, the same value can be set from
the console's secrets page (`PUT /v1/secrets/NAME` on the operator socket,
`design/adr/0050` §2); otherwise editing the sops vault as above is the path. Either
way Gatte keeps a read-only relationship with the encrypted store.

`swiss` carries several threat-intel keys; name each one and list them all with
`-env` in step 3.

## 3. Register each backend with `-transport oci`, pinned by digest

Operator commands run as the service account (they write the database it
writes). The entry names the credential variables only — never values. `--network`
is `none` by default; a backend that must reach its data source declares the
network it needs, and the signature covers it (`design/adr/0033`: besides `none`,
only `slirp4netns`, `pasta` or a named podman network).

```sh
CFG=/usr/local/etc/mcp-gateway/config.toml

# graylog -- reaches a SIEM over the host network path you permit
sudo -u mcpgw mcp-gateway upstream register -config "$CFG" -name graylog -transport oci \
  -image ghcr.io/example/graylog-mcp@sha256:<64 hex> -arg --network=slirp4netns \
  -env GRAYLOG_TOKEN

# iris
sudo -u mcpgw mcp-gateway upstream register -config "$CFG" -name iris -transport oci \
  -image ghcr.io/example/iris-mcp@sha256:<64 hex> -arg --network=slirp4netns \
  -env IRIS_API_KEY

# opensearch
sudo -u mcpgw mcp-gateway upstream register -config "$CFG" -name opensearch -transport oci \
  -image ghcr.io/example/opensearch-mcp@sha256:<64 hex> -arg --network=slirp4netns \
  -env OPENSEARCH_PASSWORD

# swiss -- reaches public threat-intel APIs; several keys
sudo -u mcpgw mcp-gateway upstream register -config "$CFG" -name swiss -transport oci \
  -image ghcr.io/example/swiss-mcp@sha256:<64 hex> -arg --network=slirp4netns \
  -env SWISS_VT_KEY -env SWISS_ABUSEIPDB_KEY -env SWISS_SHODAN_KEY
```

Each container is run with the hardened wrapper, imposed by the adapter, not by
these flags: `--cap-drop=all --security-opt=no-new-privileges`, a non-root
`--user=UID:GID` imposed on the command line, read-only root with `--tmpfs=/tmp`,
and `--pids-limit`/`--memory`/`--cpus` always present (defaults 256 / `512m` /
`1.0`, tunable in `[oci]`) (`design/adr/0028` §A, `0034`). The `-arg` list may
only repeat the fixed flags and set `--network`; `-v .../podman.sock`,
`--privileged` and any other `--security-opt` are refused (`0028` §A item 5b).

If an image declares its files for a non-default uid, set that uid in
`[oci] user` (`design/adr/0034` item 2).

## 4. Sign each entry

`sign` runs as root, because only root reads the signing key; it reads the key
as root and becomes the database owner before opening the database, so it leaves
no root-owned file there. The signature covers the digest, so it attests exactly
which image bytes run.

```sh
sudo mcp-gateway sign -config "$CFG" graylog
sudo mcp-gateway sign -config "$CFG" iris
sudo mcp-gateway sign -config "$CFG" opensearch
sudo mcp-gateway sign -config "$CFG" swiss
# or in one batch, reviewing first:
#   sudo mcp-gateway sign -config "$CFG" -all -dry-run
#   sudo mcp-gateway sign -config "$CFG" -all -manifest SHA256
```

## 5. Check and run

```sh
sudo mcp-gateway check -config "$CFG" -user mcpgw     # -online also asks the IdP
# under your service manager in production (examples/systemd/); foreground here:
sudo -u mcpgw mcp-gateway serve -config "$CFG"
```

`check` reports a FAIL with its fix if podman is missing for any `oci` entry, if
the service account lacks the subordinate uid/gid ranges rootless podman needs,
or if the vault does not resolve a named variable. The cgroup delegation of
step 0 is the operator's own manual check (`design/adr/0034`); `check` does not
verify it.

## 6. Approve each backend's tools

Once `serve` runs and dials each container, its tools arrive in quarantine —
invisible and uncallable until an operator approves exactly the definition they
read (`design/adr/0007`/`0013`). An approval takes effect on the next call,
without a restart.

```sh
# whole backend at once, after reviewing the set:
sudo -u mcpgw mcp-gateway tool review  -config "$CFG" -server graylog   # every waiting tool + a manifest
sudo -u mcpgw mcp-gateway tool approve -config "$CFG" -server graylog -manifest SHA256
# or one tool at a time:
sudo -u mcpgw mcp-gateway tool show    -config "$CFG" graylog search_messages   # the definition and its SHA256
sudo -u mcpgw mcp-gateway tool approve -config "$CFG" -fingerprint SHA256 graylog search_messages
```

Repeat for `iris`, `opensearch` and `swiss`. A tool whose definition later
changes (a rug-pull) returns to `changed` and is blocked until re-approved.

## Prove it on one backend first

Before converting all four, do the whole sequence on `swiss` only — it reaches
public APIs and needs no internal network. Register it by `oci`, sign it,
approve it, confirm the container comes up under the hardened wrapper
(`CapEff`/`CapBnd` 0, `NoNewPrivs` 1, non-root uid, the pids/memory/cpu limits),
and that `initialize` + `tools/list` work and one tool answers. Then the other
three follow the same pattern (`design/adr/0065`, Decisão item 5).

## What this keeps and what it gives up

`oci` runs each backend under a container you pin by digest and harden, under
your uid, with the network you sign — and its egress is governed by the network
policy (`design/adr/0033`), not invisible. The cost, stated plainly: the
container runs on the **same host** and under the **same service account** that
holds the vault's age key — the "one host, one service account" gap
(`design/adr/0003`/`0034`), declared, not closed. `remote` moved each backend's
keys off-host, but at the price of a backend this gateway cannot isolate and
whose egress is invisible to us (`design/adr/0058` §9). For backends that are
ours and hold production credentials, keeping the isolation and egress
visibility under our control is the trade `0065` chooses.
