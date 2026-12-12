# Handoff / resume development

Updated: 2026-12-12.

## Current state

- `main` is `507d6ec`, pushed; working tree clean.
- GitHub release `v2.1.35` (tag `v2.1.35` → `507d6ec`) is complete: 13 assets and
  `qualification-summary.json` with result `pass` for all six platform reports.
- Five releases are retained: `v2.1.35`, `v2.1.33`, `v2.1.32`, `v2.1.31`,
  `v2.1.30`. The `v2.1.29` and `v2.1.34` releases were retired; their Git tags
  are preserved.
- Local deployment runs `v2.1.35-dev.507d6ec` on both instances:
  - portal: `http://127.0.0.1:8787`
  - worker: `http://127.0.0.1:8788`
- Both containers use the local image
  `localhost/antifox-worker-web:tools-7190ed7`, supervised by
  `antifox-local.service` and `antifox-worker-web.service`.
- PostgreSQL 18.7 listens on the Unix socket
  `~/.local/share/antifox-local/socket`, port `15434`. Databases:
  `postgres` (portal) and `antifox_worker_test` (worker).
- Inventory at this commit: 64/64 entries executable-found on both instances.
  The worker declares profile `web`: 16/22 custom entries in profile; the six
  recon tools are marked “Other profile”. The portal declares no profile and
  shows all 22.

## First-run step

A fresh database is uninitialized. Complete `/setup` on each instance that needs
an administrator. The one-time setup token is printed to that container's log
(`podman logs antifox-portal` / `podman logs antifox-worker-web`). Do not commit
setup tokens or passwords.

## Architecture notes

- The portal and worker are separate AntiFox instances with separate databases.
  There is **no portal→worker task handoff or result delivery**.
- `deploy/worker/tools.map` is the cross-profile provisioning plan (46 entries).
  `profiles/<name>.txt` selects tools per node. `skill-tool.map` has 7 explicit
  skill→tool associations.
- `available` is an `exec.LookPath` check in that instance's own environment. It
  does not test execution, and a tool with no declared binary can report true.
- `in_profile` is informational today. Execution is not gated by profile.
- The worker sets `ANTIFOX_NODE_PROFILE=web` and
  `ANTIFOX_PROFILE_DIR=/opt/antifox-deploy/profiles`.
- The baked worker image adds the repository tool bundle and nmap to the pinned
  base image. It is a local tag, not a registry artifact.

## Known gaps

- Portal→worker task handoff and result delivery are not implemented.
- The worker engine needs an LLM profile; the worker is uninitialized after a
  fresh install.
- Only the web profile is deployed. Local recon/windows/re/reporting images
  exist but are not running.
- Profile membership does not block tool execution.
- nmap in the baked image comes from the host package plus copied libraries, not
  a pinned distro package.
- The baked image is pinned only by a local tag; another host must rebuild it.
- No continuous isolation or egress monitoring beyond the nftables allowlist
  and journal checks.
- `docs/inventory-display.md` records the inventory limits and fresh-deployment
  counts.

## Resume next

1. Decide the portal→worker integration. See
   `deploy/worker/INTEGRATION-DECISION.md`; option A (portal calls the worker's
   task API) is recommended.
2. Complete `/setup` on both instances with real administrator credentials.
3. If recon work is needed, deploy the recon profile image as a separate
   instance with its own port and database.
4. Add execution-level verification if real assurance is required; the current
   inventory only proves executable lookup.
5. Rebuild and redeploy the baked image when the base image or tool bundle
   changes.

## Reproduce

```bash
# Web export and binary
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist server/skillsdist
cp -r web/out/. server/webui/dist/
cp -r skills/. server/skillsdist/ && rm -rf server/skillsdist/report-generation
CGO_ENABLED=0 go build -tags embedui -trimpath -o antifox ./cmd/antifox

# Full suite (URL-style DSN required)
ANTIFOX_PG_DSN="$DSN" ANTIFOX_TEST_DSN="$DSN" ANTIFOX_SCANNER_TEST_ALLOW=1 \
  go test -count=1 -p 1 ./...
```

A database backup from the last wipe is at
`/tmp/opencode/antifox-final-wipe-backup-20261212-205045` (temporary storage).
