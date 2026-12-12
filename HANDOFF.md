# Handoff / resume development

Updated: 2026-12-13.

## Current state

- `main` is the latest pushed commit. Deployment is **held**: newer commits are verified locally but not deployed until acceptance.
- GitHub release `v2.1.35` (tag `v2.1.35` → `507d6ec`) is complete: 13 assets and
  `qualification-summary.json` with result `pass` for all six platform reports.
- Five releases are retained: `v2.1.35`, `v2.1.33`, `v2.1.32`, `v2.1.31`,
  `v2.1.30`. The `v2.1.29` and `v2.1.34` releases were retired; their Git tags
  are preserved.
- The live deployment runs `v2.1.35-dev.a971cf3` on all six nodes (built from code `a971cf3`):
  - portal: `http://127.0.0.1:8787`
  - web: `http://127.0.0.1:8788`
  - recon: `http://127.0.0.1:8789`
  - windows: `http://127.0.0.1:8790`
  - re: `http://127.0.0.1:8791`
  - reporting: `http://127.0.0.1:8792`
- Containers use local images `antifox-worker-web:tools-net`,
  `antifox-worker-re:net` and `antifox-worker-windows:net`, supervised by
  `antifox-local.service` and `antifox-worker@<profile>.service`.
- PostgreSQL 18.7 listens on the Unix socket
  `~/.local/share/antifox-local/socket`, port `15434`. Databases:
  `postgres` (portal), `antifox_worker_test` (web), `antifox_worker_recon`,
  `antifox_worker_windows`, `antifox_worker_re`, `antifox_worker_reporting`.
- Registry: 84 entries per instance (42 built-in + 42 shell). Every executable in
  `tools.map` is registered, and the nine network utilities
  (`snmpwalk`, `snmpget`, `onesixtyone`, `rpcinfo`, `ntpdate`, `tftp`, `nc`,
  `nslookup`, `dig`) are registered in all six databases.
- Profile entries present: web 27/27, recon 16/16, windows 14/14, re 20/20,
  reporting 0 planned. In-container acceptance (`acceptance.sh`) executed each
  planned tool's version probe and passed in all five profile nodes.

## First-run step

A fresh database is uninitialized. Complete `/setup` on each instance that needs
an administrator. The one-time setup token is printed to that container's log
(`podman logs antifox-portal` / `podman logs antifox-worker-web`). Do not commit
setup tokens or passwords.

## Architecture notes

- The portal and worker are separate AntiFox instances with separate databases.
  There is **no portal→worker task handoff or result delivery**.
- `deploy/worker/tools.map` is the cross-profile provisioning plan (46 entries:
  42 executable + 2 Python libraries + 2 data bundles). `profiles/<name>.txt`
  selects tools per node. `skill-tool.map` has 7 explicit skill→tool
  associations.
- `server/kali_tools.go` is the tool catalog. A test
  (`TestKaliCatalogMatchesWorkerToolMap`) fails when the catalog, `tools.map` or
  a profile reference drift apart. Catalog seeding is keyed by a content
  fingerprint, so added entries appear on upgrade without a version bump.
- `/api/tools` reports `available`, `verification` (`builtin`, `resolved`,
  `missing`, `unverified`), `binary`, `profile` and `in_profile` per entry,
  resolved in that instance's own environment. `resolved` is an
  `exec.LookPath` check: it does not prove execution, and tools with no declared
  binary are `unverified`, not verified.
- Bash steps record the executables they invoke in `activity_executables`
  (conservative parse: heredoc bodies, comments and quoted arguments are
  ignored). `/api/tools/usage` returns `basis: inferred_from_command_text` and
  aggregates calls, error results and last use per executable; Custom Tools
  shows it with a visible note. This is inferred invocation, not confirmed
  execution and not success.
- Activity summary/detail text is redacted on write for named credentials
  (`password=`, `token=`, `api_key=`...), auth headers, `--password`/`sshpass`
  values, known token formats and PEM private keys. Rows written before the
  redaction existed are not rewritten automatically; treat older activity as
  potentially sensitive. A dry run of `go run ./scripts/redact-activity`
  against a copy of the live portal database found 158 of 1,745 stored rows
  with credential-shaped text. Applying it (`-apply`) is destructive and
  requires an explicit operator decision.
- `in_profile` is informational today. Execution is not gated by profile.
- Each worker sets `ANTIFOX_NODE_PROFILE=<profile>` and
  `ANTIFOX_PROFILE_DIR=/opt/antifox-deploy/profiles`.
- The worker images add the repository tool bundle, nmap and the shared network
  utilities to the pinned base image. They are local tags, not registry
  artifacts.

## Known gaps

- Portal→worker task handoff and result delivery are not implemented.
- Execution-level verification (running each tool) is not implemented. The
  usage view records inferred invocations, and no Metasploit invocation was
  observed in the recorded history available at the time of writing.
- Profile membership does not block tool execution.
- nmap in the baked image comes from the host package plus copied libraries, not
  a pinned distro package.
- The images are pinned only by local tags; another host must rebuild them.
- No continuous isolation or egress monitoring beyond the nftables allowlist
  and journal checks.
- `docs/inventory-display.md` records the historical inventory limits and
  fresh-deployment counts at an earlier commit.

## Resume next

1. Decide the portal→worker integration. See
   `deploy/worker/INTEGRATION-DECISION.md`; option A (portal calls the worker's
   task API) is recommended.
2. Complete `/setup` on each instance with real administrator credentials.
3. Add execution-level verification if real assurance is required; the
   current inventory only proves registration and executable lookup.
4. Consider enforcing profile membership at task execution instead of only
   displaying it.
5. Rebuild and redeploy the images when the base image or tool bundle changes.

## Reproduce

```bash
# Web export and binary
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist server/skillsdist
cp -r web/out/. server/webui/dist/
cp -r skills/. server/skillsdist/ && rm -rf server/skillsdist/report-generation
CGO_ENABLED=0 go build -tags embedui -trimpath -o antifox ./cmd/antifox

# Full suite (URL-style DSN required for DB-backed tests)
ANTIFOX_PG_DSN="$DSN" ANTIFOX_TEST_DSN="$DSN" ANTIFOX_SCANNER_TEST_ALLOW=1 \
  go test -count=1 -p 1 ./...
```

A database backup from the last wipe is at
`/tmp/opencode/antifox-wipe-20261212-230001` (temporary storage; cluster dump
SHA-256 `3e32e0d8a05d508d06eeaaf1a2e866452be13e3bd65fe37eb66983fd46c80451`).

Browser acceptance is opt-in and needs a disposable database, Playwright core
and a Chromium binary:

```bash
ANTIFOX_DISPOSABLE_TEST_DSN="$DISPOSABLE_DSN" \
ANTIFOX_DISPOSABLE_READER_DSN="$READER_DSN" \
PLAYWRIGHT_PATH=/path/to/node_modules/playwright-core \
TEST_CHROMIUM_PATH=/path/to/chrome ANTIFOX_TEST_ACTUAL_UI=1 \
FIXTURE_SCREENSHOT=/tmp/tools-ui.png \
  go test -tags 'browserintegration embedui' ./server \
    -run TestDisposablePostgresBrowser -count=1 -v
```
