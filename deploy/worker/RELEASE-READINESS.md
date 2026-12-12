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
| Portal | `127.0.0.1:8787` (bwrap sandbox) | v2.1.35-dev.761507b | healthy |
| Portal database | PostgreSQL 18.7, socket `:15434`, db `postgres` | — | active |
| Worker instance | `127.0.0.1:8788` (podman, digest-pinned) | v2.1.35-dev.a441d74 | healthy, systemd-supervised (`antifox-worker-web.service`) |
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

## Portal audit pagination deployment — 2026-12-12 17:51–18:04 UAE

The live portal previously served `v2.1.35-dev.a441d74`. The pagination change
(`ListAuditLogsThrough`, the `through` API parameter and the UI query) was in
the source but absent from the served frontend: the local `-tags embedui` build
embedded `server/webui/dist`, an ignored artifact that still held the 04:50
export, while only `web/out` had been rebuilt. The release workflow and README
copy `web/out/.` into `server/webui/dist/` before `go build`; repeating that
step produced the tested artifact.

| Evidence | Value |
|---|---|
| Source | `main` at `761507b`, clean tree |
| Build | `CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-s -w -X main.version=v2.1.35-dev.761507b"` |
| Artifact | `/tmp/opencode/audit-deploy-761507b/portal` |
| SHA-256 | `0f64a83fd8b110884d3d35b4c760a087a9a10b2729efa141d5a280a779a1c0b7` |
| Embedded chunk | `0ug28jkix_iyn.js` contains `through:y.current` |
| Deployed as | `~/.local/share/antifox-local/portal-761507b`, bound at `/app/antifox` |
| Unit/binary backups | `~/.local/share/antifox-local/backups/` (timestamped) |
| Live health | `{"ok":true,"service":"antifox","version":"v2.1.35-dev.761507b"}` |

Isolated acceptance (`check.cjs`, `navigation.cjs`) against the exact artifact:
105 entries returned 101–52, 51–2 and 1 with no gaps or duplicates; navigation
First/Prev/Next/Last and a four-row append passed. The disposable database was
removed afterwards.

Live authenticated acceptance used a temporary local `acceptance_probe`
account with the Administrator role, 105 disposable `config` fixtures and four
additional fixtures during refresh; all fixtures and the account were removed
afterwards.

| Check | Result |
|---|---|
| Login redirect | `/function/tasks/` |
| Authenticated RBAC API | HTTP 200; users `acceptance_probe`, `admin` |
| API boundary snapshot | total 105; pages 105–56, 55–6, 5–1 for `through=<max id>` |
| Live page 1 / Last / Prev / First / Next | 105–56 / 5–1 / 55–6 / 105–56 / 55–6 |
| Append stability before Refresh | four appends after page 1; Last/Prev/First/Next stayed on 105–56 / 5–1 / 55–6 / 105–56 / 55–6 |
| Refresh after four appends | page 1 109–60, total 109 |
| Requests carrying `through` | 5 of 8 audit requests; first-page loads intentionally omit it |
| Cleanup | fixtures deleted per run (105 or 109), 0 left; probe account deleted; `admin` only |
| Post-cleanup audit rows | 19 = 13 original + 6 acceptance login records (2 failed probe logins, 4 successful) |
| Serving check | `/system/logs` references the chunk containing `through`; signed-out audit and RBAC APIs return HTTP 401 |

The portal journal from 17:51:12 to 18:04:28 contained 24 entries under one
start (`NRestarts=0`), including two failed probe logins caused by a
test-harness quoting error and four subsequent successful logins; no other
error, warning, panic or refusal lines. The worker instance remains
`v2.1.35-dev.a441d74` and had no journal entries in the interval; this change
is portal-only. The temporary account is not operator sign-off, and the
dashboard was not part of this acceptance.

A subsequent 30-sample health watch (10-second interval, 17:57:15–18:02:07)
returned 30/30 healthy responses for `v2.1.35-dev.761507b`, HTTP 401 for the
signed-out audit API in every sample, and no portal journal entries in the
window. The audit row count stayed at 17 and activity at 3,787; task 1
remained `created`, paused, with no completion timestamp. The running
process executable matched the deployed artifact SHA-256. The worker
journal had no entries in the same window.

After the watch, a separate live run inserted four fixtures after the first
page and navigated without refreshing. Last, Prev, First and Next stayed on
the original 105-row boundary; Refresh then adopted rows 106–109. Every run
removed its fixtures and the probe account, and the final audit table holds
19 rows.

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
- Local vet, docs, package and race commands returned success. The earlier
  scoped run below did not establish zero skipped tests; the later
  repository-wide run at `761507b` did (341/341, 0 skips, race included).
  Hosted CI remains unverified.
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

### Repository-wide local qualification — 2026-12-12 18:05–18:08, `761507b`

Ran against disposable PostgreSQL 18.7 databases with pgvector 0.8.1.
`ANTIFOX_PG_DSN` and `ANTIFOX_TEST_DSN` used URL syntax pointing at the same
database, `ANTIFOX_SCANNER_TEST_ALLOW=1` was set, and packages ran serially
(`-p 1`):

| Command | Result |
|---|---|
| `go test -count=1 -p 1 -json ./...` | 341 passed, 0 failed, 0 skipped, exit 0 |
| `CGO_ENABLED=1 go test -count=1 -p 1 -race -json ./...` | 341 passed, 0 failed, 0 skipped, no `DATA RACE`, exit 0 |

Eleven packages contained tests; the counts cover every test in the
repository. Both disposable databases were dropped afterwards. This is a
local qualification of source `761507b`; it does not replace hosted CI on
the exact published artifacts, and no push or tag occurred.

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
| Live-account acceptance | partial | A temporary local Administrator verified login, the RBAC API and audit pagination on the live portal on 2026-12-12 17:53, then was removed. An operator still needs to sign off the dashboard with an existing account. |
| Repository-wide qualification | partial | Local full suite and race detector each passed 341/341 with 0 skips at `761507b`. Hosted CI on the published artifacts remains unverified. |
| Publication | blocked on user | Local only; no push, tag or release workflow for this candidate. |
| Private registry | blocked on user | Images are local-only. |
| Task handoff and result delivery | not demonstrated | The worker database has 0 tasks, 0 activity, 0 users and 0 LLM profiles. The portal has no worker client. Options and the decision checklist are in `deploy/worker/INTEGRATION-DECISION.md`. |
| Reproducible builds | pinned, verified for recon | `install-tools.sh` now consumes the committed locks (apt versions, pipx versions, git/template commits) and the release-bundle manifest for ProjectDiscovery binaries. A rebuild from the recorded base digest matched `locks/recon.lock` for all 7 tools. Residual: base OS packages and the bundle binaries still come from the Kali archive and the release bundle. |
| Continuous isolation | partially tested | One sample per startup does not establish uninterrupted enforcement. |
| Worker auto-restart | fixed, verified | A systemd user unit (`antifox-worker-web.service`, `Restart=always`) supervises the container. Two kills were each recovered in ~5 s with egress re-applied by the entrypoint (NRestarts 1, 2). Rootless Podman itself does not honour `restart: unless-stopped`. |
| Complete log coverage | partial | All 268 saved lines matched journal records in order. The export is not a full-session record. Activity groups totaled 3,667 rows at one snapshot. |

### Saved journal reconciliation

The export beginning at 05:08 UAE (SHA-256
`c3adbb17c3e0aa7e5d276e28df82da4858e53152084d1070cc0b2e1fe5f0c377`)
spans multiple portal starts. Its 268 lines matched the first 268 retained
journal messages from that time, in order. Of the 113 outside the original
155 matches:

| Evidence | Count |
|---|---:|
| systemd service messages | 12 |
| Timestamped application tags: task 6, config 6, pg 3, rbac 3, tools 2, auth 1, kali-tools 1, mainagent 1 | 23 |
| Untimestamped application entries following a task tag on the same stream at the same journal timestamp (inferred continuations) | 60 |
| Startup banners at lines 91–96, 116–121 and 198–203 | 18 |

All three six-line blocks were identical. The four artwork lines, title and
version line format matched `printBanner` in `cmd/antifox/main.go`. The 60
inferred continuations lack explicit parent IDs. A complete-session claim
requires a terminal state and coverage across observation gaps through that end.

### Portal audit pagination

Authenticated Chromium tested the audit UI against disposable PostgreSQL.
With four higher-ID inserts during review, pages returned entries 101–52,
51–2 and 1 exactly once. Refresh showed entry 105 first. This verifies
pagination under appends, not completeness of the underlying journal.
An additional run on `127.0.0.1:18789` (binary SHA-256
`1faaa3a0deebe117e5aa72196a6c5f5e0f698eb2a9de4316a3226b64105ea790`)
verified Last, Prev and First against the original 101 rows. Changing the
result filter included rows through 105. Next preserved that boundary after
another insert; Refresh from page two returned to page one starting at 106.
The temporary instance was stopped and its database dropped.

The earlier live portal (`v2.1.35-dev.a441d74`) served 23 scripts, none with
the `through` query setter, because the embedded `server/webui/dist` export
predated the pagination change. After copying the current `web/out` export
into `server/webui/dist`, the artifact with SHA-256
`0f64a83fd8b110884d3d35b4c760a087a9a10b2729efa141d5a280a779a1c0b7` passed
both isolated suites and was deployed as `v2.1.35-dev.761507b`. Live
authenticated acceptance then verified stable page boundaries, filter reset
and refresh (see the deployment section above); the live process serves the
chunk containing `through` and signed-out APIs still return HTTP 401.

Multi-instance support was inspected in the code, not assumed. Engine
`Started`/`IsPaused` state is process-local (`server/engine.go:148-157`), so a
second instance never learns that the first is running a task.
`ClaimIntent` is atomic per intent (`db/exploration.go:379-387`), but the
planner, scheduler watermarks (`server/scheduler.go`) and trigger firing have
no cross-instance lock. Pointing two instances at one database would
therefore duplicate scheduling rather than hand off work, and no
portal→worker API or registration exists. A shared execution path would need
an architecture decision and code change, not a deployment tweak.

### Log coverage after the second reset (UAE time)

The retained `antifox-local.service` journal contained 266 entries under
one boot ID from 05:08:00 through 14:32:59 UAE on 2026-12-12. This time
window differs from the 268-line export above. Counting journal timestamps
strictly between each pair of recorded poll times gave:

| Observation gap (UTC+04:00) | Duration | Retained portal service entries |
|---|---:|---:|
| 05:47:16–11:56:45 | 6:09:29 | 0 |
| 12:00:30–12:47:57 | 0:47:27 | 0 |
| 12:50:58–14:21:58 | 1:31:00 | 0 |

The service journal cannot independently fill these gaps. Silence alone
does not show suspension, inactivity or lost records. The signed-out live
audit API returned HTTP 401; this does not qualify as operator acceptance.

Activity counts at 05:36:44, 05:37:24, 05:38:24 and 05:40:39 were 2,709,
2,731, 2,743 and 2,823. Journal queries excluded some messages and retained
only the last few matches. The activity queries grouped errors by category;
a sample message cannot establish the cause of every error in its group.

There is a gap between observations at 05:47:16 and 11:56:45. Its cause is
unknown. At 11:58:58 task 1 was `created`, unpaused, with no completion time.
The portal had 3,405 activity rows and zero findings. Nine errors since
05:40:39 were counted: five `Bash`, two `get_worker_trace` and two unlabelled.
Two model errors were also reported; the counts may overlap.

The subsequent watch was limited to 60 polls and could stop on pause.
Neither pause nor expiry proves completion. No terminal outcome or complete
journal review is established by these observations.

The watch timed out after 18 of 60 expected samples (exit 143). The last
sample had 3,652 activity rows, zero findings and no completion timestamp.
The final error summary did not run.

Startup observations at 14:32 UAE: the worker entrypoint conditionally
applies the allowlist with `NET_ADMIN` before AntiFox starts, using the same
generator as the host timer. Verified by the entrypoint log line, a present
ruleset immediately after start, three concurrent startup runs where health
was never OK without the rules, a dropped probe to 1.1.1.1:443 (timeout) and
working DNS. Separately, `podman kill` left the container stopped despite
`restart: unless-stopped`, so crash recovery is not provided by the restart
policy in this rootless setup.

Custom Tools is a database registry, not a runtime inventory. The portal and
worker each listed 42 built-in and 22 shell tools. Before 05:31 the task showed
`Bash` failing with `exec: "bash": executable file not found in $PATH` and
`ensure_kali_tool` refusing `nmap`/`httpx` (not in PATH, runtime installs
disabled). The tools page fix (refresh on focus, visible load error) is
deployed in `v2.1.35-dev.a441d74`; it does not change which binaries exist.
The `:8788` container is a separate AntiFox instance, not the in-app worker
that `get_worker_output` refers to.

Portal execution environment (2026-12-12): the bwrap sandbox read-only binds
`/usr` (bash, nmap, curl, python3, perl), `/tools-bin` (httpx, naabu, subfinder,
dnsx, ffuf, nuclei, katana, gobuster, feroxbuster, dalfox, sslscan, arjun,
jwt_tool, wafw00f, nikto, sqlmap, whatweb) and their support trees (`/opt/tools-share/sqlmap`,
`/var/lib/nikto`, `/opt/pipx`, `/opt/git`, `/opt/tools-py`, `/opt/tools-perl5`,
`/opt/tools-ruby`, `/opt/tools-ruby-lib`, `/opt/tools-share/whatweb`,
`/etc/nikto.conf`), with
`PATH=/tools-bin:/usr/bin:/bin:/usr/sbin:/sbin`. Verified by running each in the
same sandbox layout: sqlmap 1.10.12#stable, Nikto 2.6.1, wafw00f, arjun,
jwt_tool and WhatWeb 0.6.4 with 1,849 plugins (Ruby 3.3.14 bundled). Local execution in the portal departs from the portal-only design
and provides no evidence of execution on the separate worker.
