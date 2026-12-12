# Release readiness

**Decision: NO-GO for production (2026-12-12).** Local health and inventory
checks do not establish end-to-end task delivery. No publication authorized.

## Live session after reinstall — 2026-12-12 05:15:55 UAE (UTC+04:00)

Both `/api/health` endpoints returned `ok: true` and version
`v2.1.35-dev.15e9142`. The database snapshots taken in the same second showed:

| Instance | Database | Tasks | Activity rows | Latest activity (UAE) |
|---|---|---:|---:|---|
| Portal :8787 | `postgres` | 1 | 1,038 | 05:15:55.721575 |
| Worker :8788 | `antifox_worker_test` | 0 | 0 | None |

Portal task 1 had status `created`, was not paused and had no completion
timestamp. The portal audit log contained one refusal. The worker database
showed no corresponding task or activity. Service health passed, but this
session did not demonstrate task handoff or a result returned to the portal.

## Historical session before reinstall

```text
Portal :8787    ──► postgres             1 paused task, 12,697 activity rows
Instance :8788  ──► antifox_worker_test  0 tasks, 0 activity, 0 model profiles
```

The portal profile named DeepSeek Flash. Task 1 was `created`, paused, with no
completion timestamp. Three result rows mention `model_error`; later activity
exists. The one finding is `not_assessed`, with no linked traffic, evidence
or review rows. This is not a verified finding or a successful acceptance run.

## Running services

| Component | Where | Version | Status |
|---|---|---|---|
| Portal | `127.0.0.1:8787` (bwrap sandbox) | v2.1.35-dev.15e9142 | healthy |
| Portal database | PostgreSQL 18.7, socket `:15434`, db `postgres` | — | active |
| Worker instance | `127.0.0.1:8788` (podman, digest-pinned) | v2.1.35-dev.15e9142 | healthy, `restart: unless-stopped` |
| Worker database | same cluster, db `antifox_worker_test` | — | active |
| Worker egress | `antifox-worker-egress.timer` | — | active, re-applies after restart |

After reinstall, `tool_runtime_install=false` was verified on the portal.
The worker database setting was verified only before the reset.

Fresh installation (2026-12-12): the portal schema, state directory and
worker volumes were reset and redeployed on the same reviewed build. Pre-wipe
backups (both database dumps, state archive, previous unit file) are in
`~/.antifox-release-backups/pre-fresh-20261212T010623Z/`. Since then the portal
has been set up again (1 admin account, 1 task at review) and the worker has
been redeployed with its egress allowlist applied.

Second reset (2026-12-12 05:24 UTC+04) repeated the procedure on
`v2.1.35-dev.a441d74`, which adds the tools-page refresh and error banner.
Backups from before this reset are in
`~/.antifox-release-backups/pre-fresh-20261212T012426Z/`. After it, the portal
and worker each had 0 tasks and 0 activity; three consecutive health checks
were identical. Re-confirming integration needs a task to run.

## Worker images

Five local images passed runtime inventory checks. The reporting profile has
no profile tools. Presence checks do not prove successful task execution.

| Profile | Tools | Purpose |
|---|---:|---|
| `reporting` | 0 | evidence review, report writing |
| `recon` | 7 | asset and service discovery |
| `windows` | 5 | AD/Windows assessment |
| `web` | 18 | web application assessment |
| `re` | 11 | reverse engineering and exploit development |

Local image IDs and base digests: `deploy/worker/dist/worker-images.txt`
(generated, not committed). These do not identify the separately mounted binary.

## Tool mapping

| Inventory | Count | Source |
|---|---:|---|
| Kali packages available | 72,601 | Kali repository |
| `tools.map` rows | 37 | `deploy/worker/tools.map` |
| Runtime registry | 22 | DB `tools` table |
| Profile union | 37 | `deploy/worker/profiles/*.txt` |
| Skills on disk | 35 | GitHub repo at pinned commit |
| Skills registered in DB | 28 | `agent_skill_visibility` |
| Explicit skill-to-tool links | 7 | `deploy/worker/skill-tool.map` |

`inventory-report.py` passes: every registry tool is in a profile, every profile
tool is in `tools.map`. Seven skills exist on disk without a visibility row
(`incident-response`, `nuclei-evidence-review`, `playwright-cli`,
`project-discovery`, `report-generation`, `scopesentry`,
`security-awareness-training`); they are deliberate exclusions documented and
enforced in `db/skill_visibility_test.go`, not gaps.

The report lists 15 profile entries outside the runtime registry and 30 entries
without a dedicated skill. The seven explicit links are report metadata, not
evidence of runtime invocation or automatic skill assignment.

Per-profile versions were captured after build in `deploy/worker/locks/<profile>.lock`
(apt, pipx, pdtm hashes, git commits, bundle hashes, templates commit).
Snapshot comparison detects drift; it does not pin the inputs of a future build.

## Local release candidate

- Built from `main` with `-tags embedui -trimpath -ldflags "-s -w -X main.version=v2.1.35-dev"`.
- The portal subsequently received a separate audit UI build from `15e9142`
  (SHA-256 `e94b93de20770782d1e371d43f80f509205236428512f461966e42bed3aca244`).
  Authenticated Chromium acceptance against a disposable PostgreSQL database
  returned four tool events and one refusal (HTTP 200). Labels matched for
  success, failure, refusal and an unknown result. The live portal served
  identical audit HTML and 23 matching JS assets. No fixture rows were added
  to the live database. Live-account acceptance remains outstanding.
- Rollback binary: `~/.antifox-release-backups/bin-v2134/antifox` (v2.1.34).
- Local vet, docs, package and race commands returned success. The prior run
  did not establish zero skipped tests. The audit test requires a separate
  test DSN. Hosted CI remains unverified.
- Not tagged, not pushed, not qualified by the release workflow.

### Portal quality check — 2026-12-12, `ab402ac`

Go JSON test events: **86 run, 86 passed, 0 failed, 0 skipped**. Tests
covered `config` (1), `db` (48), `report` (13), and selected `server`
tests (24) matching `^Test(Audit|RefusedToolInstallIsAudited|CheckSetupToken|SetupToken|RBAC|Auth|Report)`.
This is a scoped result, not a repository-wide zero-skip qualification.

Both `ANTIFOX_PG_DSN` and `ANTIFOX_TEST_DSN` referenced the same disposable
PostgreSQL 18.7 database using a URL. The first run's keyword-style DSN
caused `TestAuthInitRequiresSetupToken` to skip despite a successful package
exit. With URL syntax, that test and `TestRefusedToolInstallIsAudited` both
ran and passed. No disposable portal or setup databases remained.

### Live portal checks — 2026-12-12, `a8a1e5f`

Performed before the fresh installation; the reviewed binary has not changed
since.

Chromium 160.0.8195.19 opened each route in a separate signed-out context on
`127.0.0.1:8787`. No credentials were submitted.

| Entry path | Final path | Password input visible | Uncaught JS errors | HTTP errors (document, script, CSS, font) |
|---|---|---|---:|---:|
| `/` | `/login` | yes | 0 | 0 |
| `/login` | `/login` | yes | 0 | 0 |
| `/system/logs` | `/login` | yes | 0 | 0 |
| `/dashboard` | `/login` | yes | 0 | 0 |

The root page reached sign-in after JavaScript ran, resolving the earlier
ambiguity from raw HTML. Signed-out `GET /api/audit/logs` returned HTTP 401.
The executable of the process listening on port 8787 (PID 385084 at review)
matched the portal SHA-256 above. The saved v2.1.34 binary matched the
pre-upgrade SHA-256 `03c100cf5770132efba7150556e5969721d0a40fc0aad3f8e51e7064067d8a11`.
This verifies the backup file, not a rollback rehearsal.

### Portal rollback rehearsal — 2026-12-12, `6f28f10`

Run on a disposable PostgreSQL database and data directory on port 18790,
never on the live portal.

| Step | Binary | Health version | Marker row | Schema tables |
|---|---|---|---:|---:|
| 1. start current | `portal-15e9142` | v2.1.35-dev.15e9142 | kept | 48 |
| 2. roll back | v2.1.34 backup | v2.1.34 | kept | 48 |
| 3. roll forward | `portal-15e9142` | v2.1.35-dev.15e9142 | kept | 48 |

The marker setting written before rollback survived both directions, the
schema table count was unchanged, and the three logs contained no
error/fatal/panic lines apart from excluded MCP/npx startup notices. The
database, data directory and listener were removed afterwards (0 remaining).
This validates the saved binary on a disposable instance, not the live
service's current session or its data.

## Fixed during readiness

- Refused installs are audited (`result=refused`), tested against PostgreSQL.
- Skill-to-tool links are explicit, removing the `file-upload-testing` → `file`
  false positive.
- Acceptance probes no longer consume the profile list via stdin (`dalfox`).
- A manual service start restored the rules after restart. The timer is
  periodic; uninterrupted enforcement across restarts was not established.

## Open items

| Item | Status | Note |
|---|---|---|
| Live-account acceptance | blocked on user | An authorized operator must confirm the dashboard and audit filters using an existing portal account. Disposable-account tests are separate. |
| Repository-wide qualification | blocked on user | Zero skips confirmed only for the 86 scoped tests. Qualification needs a push/tag decision. |
| Publication | blocked on user | Local only; no push, tag or release workflow for this candidate. |
| Private registry | blocked on user | Images are local-only. |
| Task handoff and result delivery | not demonstrated | At 05:15:55 UAE the portal recorded 1,038 activity rows; the worker recorded zero. |

Multi-instance support was inspected in the code, not assumed. Engine
`Started`/`IsPaused` state is process-local (`server/engine.go:148-157`), so a
second instance never learns that the first is running a task.
`ClaimIntent` is atomic per intent (`db/exploration.go:379-387`), but the
planner, scheduler watermarks (`server/scheduler.go`) and trigger firing have
no cross-instance lock. Pointing two instances at one database would
therefore duplicate scheduling rather than hand off work, and no
portal→worker API or registration exists. A shared execution path would need
an architecture decision and code change, not a deployment tweak.

Live rechecks UAE: 05:36:44 task 1 running, 2,709 events; 05:37:24,
05:38:24 and 05:40:39 sweeps showed 2,731 / 2,743 / 2,823 events with no new
error categories and no journal warnings or errors. Since the sandbox fix,
`Bash` has 99 successes and 4 failures (all hook policy blocks, none
environmental); `WebFetch` refusals are closed ports or static-asset guards.
The task had not ended at 05:40:39.

Post-suspend recheck (11:58:58 UAE, after the host slept ~6 hours and resumed):
task 1 still `created`, started 05:27:06, 3,405 events, 0 findings, portal
healthy. New errors since 05:40:39: 5 Bash hook blocks (policy), 2
`get_worker_trace` calls rejected for sending 6 step IDs (max 5), and 2 LLM
`model_error` results that were retried. None was an environment failure.

Custom Tools is a database registry, not a runtime inventory. The portal and
worker each list 42 built-in and 22 shell tools, yet the live task shows
`Bash` failing with `exec: "bash": executable file not found in $PATH` and
`ensure_kali_tool` refusing `nmap`/`httpx` (not in PATH, runtime installs
disabled). The tools page fix (refresh on focus, visible load error) is
deployed in `v2.1.35-dev.a441d74`; it does not change which binaries exist.
The `:8788` container is a separate AntiFox instance, not the in-app worker
that `get_worker_output` refers to.

Portal execution environment (2026-12-12 05:31 UTC+04): the bwrap sandbox now
read-only binds `/usr` (bash, nmap, curl, python3) and `/tools-bin`
(httpx, naabu, subfinder, dnsx, ffuf, nuclei, katana, gobuster, feroxbuster,
dalfox copied from the local worker images), with
`PATH=/tools-bin:/usr/bin:/bin:/usr/sbin:/sbin`. Verified inside the live
process: all listed binaries present; 12 `Bash` calls succeeded afterwards
(curl probes, Python port scan) against 1 failure. `WebFetch` failures are
mostly `connection refused` to closed ports (562), which is scan noise, not a
platform fault. Runtime installation stays disabled; tools are provisioned by
the deployment.
| Reproducible rebuilds | not established | recorded versions are post-build observations |
| Continuous isolation | not demonstrated | The restart test required manual restoration. |
