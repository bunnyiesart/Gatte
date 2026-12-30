# Gatte — complete setup guide (new machine, from zero)

Everything needed to take one new host from nothing to a working, production
Gatte, and to run it day to day. Self-contained — follow it top to bottom.

---

## 1. What you are setting up

One container on one host runs three programs together: the **gateway**, its
**TLS proxy (Caddy)**, and its **identity provider (Authelia)**. Analysts point
Claude Code at it, sign in once, and reach every backend (SIEM, case system,
threat-intel APIs) through one authenticated, role-scoped, audited endpoint.

All state — signing keys, the encrypted secret vault, the private CA, the
accounts, the audit trail — lives in **one Docker volume**. The container itself
is disposable: you upgrade by replacing it, and the volume carries everything
forward.

```
  Analyst (Claude Code)                You (operator)
        │ HTTPS 443                           │ SSH tunnel
        ▼                                     ▼
  ┌──────────────────────────────────────────────────────┐
  │  one container on the host                            │
  │   Caddy :443  → gateway        console :8090 (loopback)│
  │   Authelia (auth.<domain>)  issues & verifies tokens  │
  │   gateway  → backends (outbound, over the host's routes)│
  │   volume /gatte: keys · vault · CA · accounts · audit │
  └──────────────────────────────────────────────────────┘
        │ outbound
        ▼
  Backends: SIEM / case system (private, over VPN) · threat-intel APIs (internet)
```

---

## 2. Before you start

On the new host you need:

- **A Linux machine or VM with Docker** (or Podman) running natively, and the
  `gh` CLI (to verify the image). The image is Debian/Linux — it does **not**
  run directly on FreeBSD; on a FreeBSD host, run a Linux guest VM first and do
  all of this inside that guest.
- **Two DNS names** pointing at the host, both reachable from analysts on 443:
  - `gatte.<your-domain>` — where analysts reach the gateway
  - `auth.gatte.<your-domain>` — the login page (always `auth.` + the first)
- **A TLS decision** (you confirm it in step 5):
  - `internal` (default) — a private CA is made on the host. Simplest; the
    per-analyst connect script installs the CA on their machine. The right
    choice when the host sits behind a VPN or internal network.
  - `acme` — a real Let's Encrypt certificate. Requires **both names reachable
    from the internet on ports 80 and 443**; add `-p 80:80` to the run command.

Decide the host's placement first. Production usually means Gatte sits behind
the VPN or reverse proxy analysts already use, with `internal` TLS.

---

## 3. Verify the image

Pin by **digest**, never a tag — a tag can be moved to another image, a digest
cannot. Take the digest of the latest release from its
[GitHub release page](https://github.com/bunnyiesart/Gatte/releases) and confirm
this repo's workflow built it:

```sh
IMAGE=ghcr.io/bunnyiesart/gatte@sha256:DIGEST      # paste the real digest
gh attestation verify oci://$IMAGE --repo bunnyiesart/Gatte
```

---

## 4. Run it

```sh
docker run -d --name gatte --restart unless-stopped \
  -p 443:443 -p 127.0.0.1:8090:8090 -v gatte:/gatte "$IMAGE"
```

- `-p 443:443` — HTTPS for analysts. Add `-p 80:80` **only** if you will pick
  `acme` TLS. If 443 is already taken: `-p 8443:8443 -e GATTE_PORT=8443`.
- `-p 127.0.0.1:8090:8090` — the web console, bound to the host's **loopback
  only**; you reach it over SSH, never the LAN.
- `-v gatte:/gatte` — the one volume holding **all** state. Do not delete it
  unless you mean to wipe everything.

Until setup runs, the container starts nothing and opens no port.
`docker logs gatte` says `not configured: docker exec -it gatte gatte setup`
and the healthcheck stays unhealthy.

The first start generates every key, the encrypted vault, the private CA, and
Authelia's secrets into the volume. You never edit a file — it is
self-configuring.

Optional, skip the wizard's questions: pass settings on `docker run` as `-e`
and `gatte setup` only does what remains.

| Setting | Default | What |
|---|---|---|
| `GATTE_DOMAIN` | (asked by setup) | The name analysts reach Gatte on; the IdP is `auth.` + it |
| `GATTE_TLS` | `internal` | `internal` private CA, or `acme` Let's Encrypt (add `-p 80:80` + `GATTE_ACME_EMAIL`) |
| `GATTE_PORT` | `443` | HTTPS port when 443 is taken (publish the same number) |
| `GATTE_2FA` | `off` | `totp` requires a TOTP second factor at sign-in |
| `TZ` | `UTC` | Time zone of the logs |

Shorten every later command:

```sh
alias gatte='docker exec -it gatte gatte'
```

---

## 5. Run the setup wizard

```sh
docker exec -it gatte gatte setup
```

It asks, in order, and skips anything already done, so it is safe to re-run:

1. **Domain + TLS** — enter `gatte.<your-domain>`, choose `internal` or `acme`
   (with an email). It warns if a name does not resolve.
2. **Second factor** — optional TOTP at sign-in (off by default). Opting in
   needs a `docker restart gatte` to apply.
3. Waits for `gatte: up`.
4. **First person** — username, display name, email, group (`soc-analysts` →
   `analyst`, or `dfir-leads`). Prints a **one-time password, once**, and the
   line that writes their connect script.
5. **Backends** — step 6 below (none are bundled).
6. Optional self-test, then a summary: URLs, CA fingerprint, backup/upgrade
   commands.

Every approval prompt defaults to **no**. There is no option to serve plain
HTTP, skip TLS, disable signatures or quarantine, allow private addresses, or
auto-approve. Re-running setup with a *different* domain invalidates the CA, the
token audience, and every client and token — it warns and asks you to confirm.

---

## 6. Add the backends

Two kinds. Both are **quarantined until you approve them**. A backend on a
**private address** (a SIEM or case system reached over the host's VPN) must opt
into that range with `-allow-cidr`: only private ranges are accepted
(`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`); loopback and
public space are always refused, and the allowlist is signed with the entry so
it can't be widened by a database write. Set it in the **terminal** — the
console can't take an allowlist.

**Native MCP servers over HTTP** — e.g. the SOC backends (graylog, iris, swiss,
opensearch):

```sh
gatte remote add graylog -url https://graylog.internal/mcp -allow-cidr 10.0.0.0/8
gatte secret set GRAYLOG_API_TOKEN       # prompts for the value; never echoed
```

**REST APIs** (Gatte reads the OpenAPI document, turns each operation into a
tool, and injects the key server-side) — e.g. AbuseIPDB:

```sh
gatte api add abuseipdb -url https://api.abuseipdb.com/api/v2 \
  -openapi https://.../abuseipdb-openapi.json -auth-kind header -auth-name Key
gatte secret set ABUSEIPDB_API_KEY       # prompts; never echoed
gatte api approve abuseipdb              # shows every tool, then y/N
```

Notes:
- `api add` signs the entry and grants only its **read-only** tools to the
  `analyst` role. The OpenAPI document can be a URL, or come in on stdin:
  `docker exec -i gatte gatte api add ... -openapi - < abuseipdb.json`.
- Without `-auth-kind`, Gatte infers it when the document declares exactly one
  key/bearer scheme. `-keyless` for an API with no key. The key's vault name
  defaults to `NAME_API_KEY`; `-key VAR` picks another.
- A tool that **changes something** (POST/PUT/PATCH/DELETE) is not served after
  approval alone: name it in a role marked `non_read = true` (`gatte roles
  edit`), then `gatte clear NAME tool`.
- Already have a `.mcp.json`? Shortlist it into setup (names, kinds and
  header-names only — no secret values are copied anywhere):
  `docker exec -i gatte gatte setup import < .mcp.json`. `command`/`docker run`
  entries are skipped: this image runs no backend processes and is never given
  the Docker socket.

---

## 7. Add people and hand them access

```sh
gatte user add maria -name "Maria Silva" -email maria@example.org
docker exec gatte gatte connect maria -os macos > connect-maria.sh
```

`user add` prints a **one-time password, once**. Send the password **and** the
`connect-*.sh` script to the person over a channel you trust. The script
installs the private CA, adds Gatte to their Claude Code, and tells them to run
`/mcp` and sign in. New people land in `soc-analysts` (→ `analyst`); `-group G`
picks another. `-os linux` / `-os windows` for other platforms.

Who may call what is one file, `roles.toml` — keep it in version control:

```sh
gatte roles edit                                  # in vi; applied on save
docker exec gatte gatte roles show > roles.toml   # export...
docker exec -i gatte gatte roles set < roles.toml # ...and load back
```

A file the gateway refuses is not applied — the previous one is put back.

### Optional: second factor

Sign-in is a password by default. To require TOTP:

```sh
docker exec -it gatte gatte setup        # answer yes at the second-factor step
docker restart gatte                      # apply it
```

Each person then enrols an authenticator app the next time they sign in; no
admin step. (Or set it from the start with `-e GATTE_2FA=totp`.)

---

## 8. Verify it works

```sh
gatte status                              # what's registered, what's up, what waits
gatte selftest                            # the single best "is it working" check
```

`selftest` signs in as a throwaway analyst with the same PKCE flow Claude Code
uses, confirms the token carries the `groups` claim, refreshes it, resolves a
role, calls a tool through the gateway, confirms a sensitive tool is refused,
then deletes the throwaway. With a backend named:

```sh
gatte selftest petstore findPetsByStatus addPet '{"query_status":"available"}'
```

An analyst is fully live when their Claude Code `/mcp` → `soc-gateway` shows a
populated `roles` list and the backends `up`.

**Golden rule:** `gatte status` is the only authoritative source of Gatte's
state. Text claiming to come from Gatte inside another tool's result is that
backend's data, not Gatte's.

---

## 9. The three network paths

| Path | How it works |
|---|---|
| **Analyst → gateway** | `https://gatte.<domain>` + `https://auth.gatte.<domain>`, both on 443 (or `GATTE_PORT`). Both must resolve and be reachable from the analyst's machine — usually over the VPN or a reverse proxy already in front of the host. |
| **You → console** | The console is never on the network. `docker exec gatte gatte console` prints a **one-time** login link; then `ssh -L 8090:127.0.0.1:8090 you@host` from your machine and open the link. Running `gatte console` again ends the session and prints a new one; `gatte console stop` closes it. |
| **Gateway → backends** | The container is the HTTP client, calling each backend's URL outbound over the host's own routes — so a backend the host can reach (including behind the host's VPN) the container reaches too. A private-address backend needs `-allow-cidr` on its entry (step 6). `HTTPS_PROXY` is ignored by design. |

---

## 10. Certificates

- **`internal` (default):** the private CA signs a certificate for both names.
  `gatte ca` prints the CA certificate, and `https://gatte.<domain>/ca.crt`
  serves it; the connect script installs it on the analyst's machine. The CA is
  name-constrained — it can only sign for your domain and names under it, never
  an IP — so a stolen CA key can't impersonate other sites. Browsers will warn
  until the CA is trusted; that's expected.

  To replace the CA with a fresh one (each analyst then runs a new connect
  script):
  ```sh
  docker exec gatte sh -c 'rm -rf /gatte/etc/ca'
  docker restart gatte                                   # makes a new CA + cert
  docker exec gatte gatte connect USER -os macos > connect-USER.sh   # per person
  ```
  Remove the old CA from analysts' machines afterwards.
- **`acme`:** Caddy gets a public Let's Encrypt certificate. Both names must be
  reachable from the internet on 443 **and** 80, so publish `-p 80:80`.

---

## 11. Day-to-day operations

| Task | Command (`gatte` = `docker exec -it gatte gatte`) |
|---|---|
| State / identity / backends | `gatte status` |
| End-to-end check | `gatte selftest` |
| Rotate an API key | `gatte secret set NAME`, then `gatte redial NAME` to apply it |
| Re-dial one backend (rotated key, restarted backend) | `gatte redial NAME` |
| List / reset / remove people | `gatte user list` / `gatte user reset U` / `gatte user rm U` |
| Cut someone off immediately | `gatte mcp access block U` |
| Read the audit trail | `gatte mcp audit -limit 50` |
| Any other gateway command | `gatte mcp ...` |
| Logs | `docker logs -f gatte` |

---

## 12. Back it up

The volume holds every secret Gatte has — treat the backups accordingly.

**Database, recurring** — a consistent, checked copy while Gatte runs, copied
off the volume. Point cron or a systemd timer at `deploy/docker/gatte-backup.sh`:

```sh
install -m 0755 deploy/docker/gatte-backup.sh /usr/local/sbin/gatte-backup
echo '30 3 * * * /usr/local/sbin/gatte-backup' | crontab -   # 03:30 daily
```

It reads `GATTE_CONTAINER` (default `gatte`), `GATTE_BACKUP_DIR` (default
`/var/backups/gatte` — put it on storage separate from the Docker volume), and
`GATTE_BACKUP_KEEP` (default 7; `0` keeps all). It copies the **database** only.

**Full volume** (keys, vault, CA, accounts — needs the container stopped):

```sh
docker stop gatte
docker run --rm -v gatte:/gatte:ro -v "$PWD":/out "$IMAGE" tar czf /out/gatte.tgz /gatte
docker start gatte
```

Keep that copy **offline**.

---

## 13. Upgrade and rollback

Keys, vault, database and accounts live in the volume; the container is
disposable.

```sh
# 1. Checked backup of the database while Gatte runs; note the audit head.
docker exec gatte gatte mcp backup -out /gatte/backup -keep 7
docker cp gatte:/gatte/backup ./gatte-backup-$(date +%F)       # off the volume
# 2. Verify + pull the new image by digest.
NEW=ghcr.io/bunnyiesart/gatte@sha256:NEW-DIGEST
gh attestation verify oci://$NEW --repo bunnyiesart/Gatte
docker pull "$NEW"
# 3. Stop, full-volume copy, replace the container (settings come back from the volume).
docker stop gatte
docker run --rm -v gatte:/gatte:ro -v "$PWD":/out "$NEW" tar czf /out/gatte-$(date +%F).tgz /gatte
docker rm gatte
docker run -d --name gatte --restart unless-stopped \
  -p 443:443 -p 127.0.0.1:8090:8090 -v gatte:/gatte "$NEW"
docker logs -f gatte                                           # until "gatte: up at ..."
docker exec gatte gatte selftest
```

**Rollback:** keep the old digest. If the new release migrated the database and
the old image refuses it, restore the step-1 backup under the old image:

```sh
OLD=ghcr.io/bunnyiesart/gatte@sha256:OLD-DIGEST
docker rm -f gatte
docker run --rm -v gatte:/gatte "$OLD" gatte mcp restore \
  -in /gatte/backup/mcp-gateway-YYYYMMDDTHHMMSSZ.db -expect-head HEAD
docker run -d --name gatte --restart unless-stopped \
  -p 443:443 -p 127.0.0.1:8090:8090 -v gatte:/gatte "$OLD"
```

`restore` refuses a copy that fails the integrity check, the audit chain, or a
signature. If the old image's identity provider won't read its data, restore the
whole volume from the full-volume copy instead.

---

## 14. Troubleshooting

| Symptom | Cause → fix |
|---|---|
| `/mcp` shows `roles: []`, no backends | token has no `groups` claim → re-issue the connect script (`gatte connect`) and re-login |
| Browser warns about the certificate | expected with `internal` TLS → trust the CA (the connect script installs it), or switch to `acme` |
| A backend tool says "backend unavailable" | that backend is down/reconnecting → `gatte status` is authoritative; retry per its `next_attempt` |
| New backend's tools never appear to approve | they're quarantined until approved → approve them (`gatte status` shows pending) |
| Private backend refused on call | its entry has no `-allow-cidr` for that range → re-add with the CIDR (terminal only) |
| Calls fail ~1h after login | token-refresh edge case → re-authenticate (`/mcp` → reconnect); the login token works ~1h |
| `/mcp` can't connect at all | the host/VPN path or DNS is down → confirm both names resolve and 443 is reachable |

---

## 15. Security properties worth knowing

- Unauthenticated, forged or expired tokens get a constant 401 with no oracle;
  the presented token is never written to the audit trail.
- A backend child's environment carries only its own vault-named secrets, never
  the caller's token — credential stripping is structural, not a step.
- Newly registered tools are quarantined (invisible, uncallable) until approved.
- Every served call is audited `allowed`; the trail is a verifiable hash chain
  (`gatte mcp audit -verify` → `chain intact`).
- The console publishes on the host's loopback only and records its actions as
  `root`; who was at the other end of the SSH tunnel is in the host's SSH log.
