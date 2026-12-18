# Post-deployment QA work record

## Current status (2026-12-18)

The latest 360° audit and six-node deployment evidence is recorded at the end
of this file. The clean `559b77f` build is now deployed to all six local nodes
(see **Promotion of the validated candidate** below); the full
disposable-database gate, race suite, browser E2E and authenticated live
checks passed. It is an unsigned `dev` build, not a signed release artifact. The sections dated 2026-12-17 below
are **historical snapshots**, not a list of current blockers. They are retained
to show which defects were discovered and how they were resolved.
The [original-plan traceability audit](ultra-original-plan-audit.md) identifies
upstream capabilities outside the narrower local implementation; these
checks must not be read as proof of exact 30-item upstream parity.

Current operator-only configuration: a GitHub token is required to enable the
disabled `github` MCP server; signed policy distribution requires its public
trust keys. Generated administrator credentials are stored outside git in
`~/.config/antifox/node-credentials.env` (mode 600); rotate them at handover.

## Historical verified evidence (2026-12-17)

- Live local portal and five worker containers run the same binary SHA-256:
  `cd14627a41b06bd152e8c072ef06c22f76ac7a6211a1b247a8d02c24e989f6c7`.
- All six respond with HTTP 200 for `/api/health` and
  `/system/security-review`. Portal authentication remains initialized; the
  five workers remain uninitialized. Health is not a functional child-process
  or authenticated UI readiness check.
- `bash scripts/verify.sh`, with separate disposable PostgreSQL databases for
  backend and browser tests, passes before and after commit `da6e023`:
  `verify: OK` and `browser E2E: PASS`.
  Logs: `/tmp/opencode/postqa-verify.log` and
  `/tmp/opencode/postfix-verify.log`.
- Initial `go test -race -p 1 -count=1 -timeout 10m
  -coverprofile=/tmp/opencode/postqa-coverage.out ./...` exits successfully.
  Aggregate statement coverage is **38.0%**, not complete coverage.
  Some opt-in tests require additional environment variables or runners.
  Logs: `/tmp/opencode/postqa-race.log` and
  `/tmp/opencode/postqa-coverage-summary.txt`.
- Expanded race execution with opt-in database tests exposed a runner
  configuration error: the opt-out test requires the literal database name
  `antifox_optout_fixture`, rather than a timestamp-suffixed name. That run
  recorded 580 passing test events, one failed fixture precondition and one
  skipped DOCX export subtest. Re-execution uses the required newly created
  disposable database; no test assertion was changed.
- Real local SearXNG JSON queries from every worker return 20 results for
  `postgresql documentation`, with one unresponsive upstream engine reported.
  This verifies worker-to-search connectivity and usable results, not the
  authenticated application's search UI.

## Fixes

Commit `da6e023`:

- Parenthesize the dashboard's nullish fallback before comparing in-flight
  activity with zero; negative values must not render as positive activity.
- Use `matchAll` for traffic snippet iteration, retaining the existing marker
  parsing and rendering behavior.
- Separate RBAC permission group initialization from array insertion.

At the time of this 2026-12-17 snapshot, these fixes had not yet been
deployed. They are included in the later verified build. No endpoints,
permissions, search providers, or isolation checks were removed or disabled.

## Historical open findings (2026-12-17; resolved or scoped below)

- Initial strict UI lint: 207 errors, 137 warnings, 544 informational
  diagnostics across 121 checked files. Full machine-readable diagnostics:
  `/tmp/opencode/postqa-lint.json`. The initial counts precede `da6e023`.
  Existing lint rules have not been weakened.
- Live bubblewrap cannot complete a harmless `/usr/bin/true` namespace probe:
  the portal reports `Can't mount proc on /proc: Operation not permitted`;
  workers report `Unexpected capabilities but not setuid, old file caps config?`.
  The worker processes inherit `CAP_NET_ADMIN` for egress setup.
- Browser/filesystem stdio MCP startup does not receive a process-isolation
  context and refuses execution. Do not suppress the error or remove the
  mandatory boundary as a workaround.
- Authenticated live portal tests require an operator-provided credential or
  supported test session. Do not reset the existing account, mint JWTs from
  the stored signing key, or initialize worker administrators merely to test.
- Full-repository coverage closure, all opt-in runners, strict lint cleanup,
  repeat stability testing, and verified deployment of fixes remain pending.

## Historical operator items (resolved during go-live closure)

Authenticated live smoke and live functional tests later passed on all six
nodes. The deployed `universal-mcp` image runs the MCP entries via installed
binaries (see **Go-live closing evidence** and the 2026-12-18 360° audit below).
The following two items describe the state *before* that closure:

1. **Authenticated live browser E2E:** provide the existing portal
   administrator password through a secure channel (or a supported test
   session). It is not stored in this repository or the QA record.
2. **MCP runtime provisioning decision:** the nested-namespace limitation is
   now covered by the unprivileged Landlock boundary, but the worker image has
   no `npx`/`node`, so the seeded stdio MCP servers still cannot launch.
   Options are: install node/npm in the worker image, or replace those MCP
   entries with commands available in the image.

## Safety constraints

Keep live databases and accounts intact. Use disposable databases for destructive
tests, emergency stop, schema failure injection and fixture account creation.
Do not broaden live container privileges or remove isolation to obtain a pass.
Preserve existing search configuration and distinguish health, fixture tests,
live search connectivity and authenticated end-to-end readiness.

## Continued remediation evidence

- `1c8b8ec`, `b856bea`: removed unused imports without changing runtime behavior.
- `fa210bb`: gave 13 non-submit UI controls an explicit button type.
- `210a9ba`: clarified asset-selection and graph-layout side-effect loops.
- `77ffdf7`: retained explicitly configured MCP environment values inside the
  mandatory isolation boundary while continuing to filter controller secrets.
  The real isolated MCP handshake, token delivery and filesystem/ambient-secret
  denial tests pass five repetitions with `-race`.
- `0dd97dd`: added explicit label/control associations for all 22 reported native
  label errors. Targeted label/button/import lint and TypeScript pass.
- `96786b0`: reported knowledge/MCP loading errors rather than swallowing them,
  awaited intercept mutation refreshes, and marked already-handled background
  operations explicitly. TypeScript and whitespace checks pass.
- Current strict lint: **152 errors, 126 warnings, 544 informational
  diagnostics**, recorded in `/tmp/opencode/qa-async-lint.json`.
- Full verification including browser E2E passes through `0dd97dd`:
  `/tmp/opencode/labelqa-verify.log` ends with `browser E2E: PASS`, `verify: OK`.
- Expanded race run using the required `antifox_optout_fixture` database
  succeeds: **581 passing test events, one skipped DOCX subtest; 38.4%
  aggregate statement coverage**. Evidence:
  `/tmp/opencode/postfix-race2.jsonl`,
  `/tmp/opencode/postfix-race2-coverage-summary.txt`.
- The original DOCX skip was not evidence of a missing Python package:
  `report/docx.go` returned `ErrRendererIsolationUnavailable`
  unconditionally. This source defect is addressed below; live qualification
  remains required.
- A harmless worker bubblewrap probe with inherited/ambient capabilities dropped
  progresses past the capability error but still fails mounting `/proc`.
  No live container capability, seccomp, or namespace restrictions were relaxed.

These remediation commits are not yet deployed. The earlier binary health
results do not qualify the new code or prove complete live functionality.

### Isolated DOCX restoration

- `802780a` replaces the unconditional renderer refusal with a Linux/bubblewrap
  process in a private per-export directory. Only report JSON, the embedded
  renderer and explicitly staged image files are exposed; parent asset
  directories and inherited controller credentials are not.
- Reports are published after successful rendering with mode 0600, and
  intermediate workspaces are removed. Missing optional images retain their
  prior skip behavior.
- Real tests verify an embedded logo in the DOCX archive, positive goal-outcome
  export, explicit/deduplicated image staging, intermediate-file cleanup,
  workspace writes and denied controller-file/environment access. The existing
  untrusted-interpreter fail-closed test remains intact.
- `go test -race -count=1 -v ./report` passes, including
  `TestGoalOutcomeExports/docx` without a skip.
  `go test -race -count=5 ./report` also passes.
- `b6f7ffd` reports skill loading failures rather than swallowing them.
  TypeScript passes. Strict lint is now **145 errors, 126 warnings**:
  `/tmp/opencode/qa-docx-lint.json`.
- Expanded full race/coverage execution after the renderer fix passes with
  **585 passing test events, zero failures, zero skips; 38.8% aggregate
  statement coverage**. Logs: `/tmp/opencode/docxqa-race.jsonl` and
  `/tmp/opencode/docxqa-coverage-summary.txt`.
- The disposable-database repository/browser gate was also launched after the
  renderer fix. Its result must be reviewed before rollout; neither package
  tests nor availability probes certify nested bubblewrap in live containers.

### Further static and stability remediation

- `3ad8da4` adds native keyboard-accessible evidence zoom, backdrop dismissal and
  upload buttons, retaining paste/drop behavior.
- The first post-DOCX browser run failed with Turbopack malformed Google-font
  import queries and `/login` HTTP 500. `4ca984b` uses Next's supported Webpack
  E2E bundler, without removing fonts, routes or assertions. The fresh full gate
  `/tmp/opencode/evidenceqa-verify.log` passes, and
  `npm run build:static -- --webpack` passes:
  `/tmp/opencode/qa-production-web-build.log`.
- A three-repeat race run exposed stale task fixture IDs on repeats two and
  three (six assertion failures). `572ca44` expires the fixture cache during
  cleanup and adds a real database/cache-lifetime regression test. Existing
  task-reference assertions and database triggers are unchanged.
- Post-fix targeted task-reference tests pass **10 race-enabled repetitions**.
  The full `go test -json -race -p 1 -count=3 -timeout 10m ./...` passes with
  **1,761 passing test events, zero failures or skips**:
  `/tmp/opencode/fixtureqa-targeted.log`,
  `/tmp/opencode/fixtureqa-stress.jsonl`.
- `c38d302`, `fdf5d03`, `7ce892e`, `9b03e8f` surface previously silent request
  and clipboard failures, preserve loaded data and retries, and explicitly
  acknowledge handled background operations. All reported empty-block and
  floating-promise diagnostics are resolved without disabling lint rules.
- `f5938d8`, `8b23a84`, `312e32e`, `1c246a8` remove unused private bindings,
  preserve dashboard refresh requests, use equivalent nullish defaults, and
  stabilize hooks without discarding editor contents on language changes.
- `0ab855b`, `2a08a3d`, `7617e26` make MCP cards, asset suggestions and the
  skill tree operable without nested controls, with a real browser fixture that
  drives the skill tree only by keyboard.
- `ce6e768`, `8d4f076`, `050e38f` resolved every nullish-coalescing finding with
  behavior-preserving rewrites and removed translator dependencies that were
  already covered by `t`'s identity.
- Later commits resolved every hook-dependency error (`0925482`, `e92ec04`),
  removed redundant optional checks proven by component types (`ddc59ef`) and
  fixed remaining optional-chaining/numeric checks (`c930182`). Current strict
  lint: **0 errors and 108 warnings**, with TypeScript passing. Remaining
  warnings are style/strictness findings (nested ternaries, array-index keys,
  non-null assertions, explicit `any`, document cookies, three heuristic
  unnecessary-condition reports, three `<img>` elements). No claim of
  strict-limit completion, comprehensive coverage, or live authenticated QA is
  made.
- A later pass resolved every remaining warning: `809b508` sorts Tailwind
  classes and uses template literals mechanically. Strict lint now reports
  **0 errors, 0 warnings and 0 informational diagnostics** across 126 files,
  with TypeScript passing.
- A harmless live namespace trace creates its isolated namespaces and mounts
  other filesystems successfully, but the private procfs mount returns EPERM.
  The same failure occurs with util-linux
  `unshare --user --map-root-user --mount --pid --fork` and with a fresh proc
  mount at a temporary directory: `mount: ... fsmount() failed: VFS: Mount too
  revealing.` This is the kernel's locked-mount restriction for nested user
  namespaces in this rootless container, not an invalid bubblewrap argument.
  No procfs masking, container privileges or sandbox checks were relaxed.
- `5460709`, `ea10052` and `a501a52` add an unprivileged Landlock boundary and
  select it when a real bubblewrap probe fails. Live proof inside
  `antifox-portal`: a workspace write and `/dev/null` use succeed, while
  `/state/data/jwt.key` and `/proc/self/environ` are denied. Worker task
  sandboxes, DOCX rendering and startup MCP discovery now use the selected
  boundary. MCP discovery proceeds past isolation and fails only because
  `npx`/`node` are absent from the image; that is a provisioning decision, not
  an isolation failure.

### Live redeploy of the validated build

- `/tmp/opencode/finalqa-verify.log` records the full repository gate on
  `050e38f`: `verify: OK` with browser E2E PASS.
- Six live containers were redeployed from `050e38f` (binary SHA-256
  `3cf0a42469fe4a8fa12e1aaf5c4ae9c047e00bf0155290c7aa90fbb43952e0be`) after
  an inode-preserving swap and a verified pre-deploy backup.
- All six serve `/` 200, `/api/health` 200 and `/system/security-review` 200;
  unauthenticated security APIs return 401 and the served UI matches the
  embedded export. All six databases retain 63 tables, 7 roles and 42
  permissions with the portal account and audit history preserved.
- Web search settings are unchanged and all five workers returned 20 local
  SearXNG results. Worker egress retains 11 accept rules. Logs show no panics.
- stdio MCP autodiscovery still fails closed because bubblewrap cannot mount
  `/proc` in these containers; no restriction was relaxed. Authenticated live
  browser QA still requires the operator's portal credential.
- Deployment record:
  `/home/sniffer/.antifox-release-backups/live-deploy-050e38f-20261217T185553Z.txt`.
- Later remediation was redeployed at `ddc59ef` (binary SHA-256
  `dd40e596600d6ce3a8239c00e9b599cedb09fb48745349df14a6bc39b5503ae4`) after
  `/tmp/opencode/batchqa-verify.log` (`verify: OK`, browser E2E PASS) and
  `/tmp/opencode/batchqa-race.jsonl` (587 passed, zero failures/skips; 38.8%
  coverage). All six live nodes again pass the health, authentication-boundary,
  UI-identity, search-connectivity, egress and no-panic checks.
  Deployment record:
  `/home/sniffer/.antifox-release-backups/live-deploy-ddc59ef-20261217T190753Z.txt`.
- The zero-lint build was redeployed at `8f41503` (binary SHA-256
  `afbaa2f78bb9350c0f814c54237f5158e1691b97d1f1ea32eea9f3d98450156b`) after
  `/tmp/opencode/cleanqa-verify.log` and a 587-test race run. Live health,
  authentication boundary, UI identity, search, egress and log checks pass.
  Deployment record:
  `/home/sniffer/.antifox-release-backups/live-deploy-8f41503-20261217T193740Z.txt`.
  Commits after it change only documentation and tests, so the deployed runtime
  is current.

### Coverage measurement and closure

- Each test binary measures only its own package by default, which made the
  earlier 38.8% aggregate understate integration coverage. Re-running with
  `-coverpkg=./...` measures the whole module: **48.1%** before new tests and
  **48.7%** after, with 587 then 597 race-enabled tests passing. Evidence:
  `/tmp/opencode/coverpkg-coverage.out`,
  `/tmp/opencode/coverqa-race.jsonl`,
  `/tmp/opencode/coverqa-cov.out`.
- `5583174` adds real traffic-store tests for paging, host/text/advanced
  filters, task-host scoping, status classes, metadata lookup, exchange
  retrieval and upstream validation. `293a86c` adds raw intercept-rule CRUD
  and enabled-tool cache invalidation.
- Further real tests (`dc56652`, `ed181fd`, `7cd057e`, `7581b26`, `2148889`,
  `cde36f0`/`0671050`) cover intake parsing, MISP/TAXII bounds, signing
  validation, YARA brace contexts, guard intercept decisions, safety-lab panic
  containment and emergency-stop authorization/revocation/audit. The latest
  gate (`/tmp/opencode/restoreqa-verify.log`,
  `/tmp/opencode/restoreqa-race.jsonl`) passes with **624 race-enabled tests**
  and **49.1%** cross-module coverage.
- Aggregate coverage is not a substitute for reviewing every critical path;
  remaining low-coverage areas include agent orchestration, the engine, and
  self-update. No 100% coverage claim is made.

## Go-live closing evidence (2026-12-18)

- MCP stdio runtime: the derived image `universal-mcp` adds Node.js, the seeded
  MCP servers and Chromium. All six containers were recreated on it from their
  saved inspect data; 19 security-relevant settings matched the originals with
  zero differences apart from the image. `browser` (25 tools) and `filesystem`
  (16 tools) report `ok` in all six databases. The server entries use installed
  binaries rather than `npx`, which the egress allowlist cannot reach.
- Isolation: bubblewrap is probed per host; when its nested procfs mount is
  refused, the Landlock boundary is used. Live proof denies `/state/data/jwt.key`
  and `/proc/self/environ` while allowing workspace writes.
- Authenticated live smoke (`web/e2e/live-smoke.mjs`) ran against the live portal
  with a temporary administrator that was removed afterwards (only `admin`
  remains). Thirteen routes rendered with no console or HTTP errors, and the
  live web search backend is `searxng`. Evidence:
  `/tmp/opencode/live-smoke/result3.log`.
- `980d78b` makes an unconfigured optional policy key an empty state (HTTP 200,
  `configured:false`) instead of a 503; an invalid configured key still fails.
- Final full gate `/tmp/opencode/golive-verify.log`: `verify: OK`, browser E2E
  PASS. Final race suite: **644 passed, zero failures or skips**
  (`/tmp/opencode/golive-race.jsonl`), cross-module coverage **49.5%**.
  Strict lint reports **0 errors, 0 warnings, 0 infos**.
- Aggregate coverage remains a measurement, not proof of every path. Agent
  orchestration, the engine loop and self-update retain lower coverage.

### Administrator provisioning (2026-12-18)

- The portal has a second administrator `golive-admin` (role `admin`); the
  original `admin` account is untouched.
- The five worker instances were initialized through the supported
  `/api/auth/init` setup flow, each with its own generated password.
- Real logins were verified against all six nodes (HTTP 200 with a token).
- Credentials live only in `~/.config/antifox/node-credentials.env` (mode 600);
  they are intentionally not recorded in this document or in git.

### Authenticated live functional test (2026-12-18)

Run against every node with its administrator account: login, task/stat/
settings/RBAC/MCP/tools/agents/security-timeline reads, the application's own
web-search test (SearXNG returned 3 results), the harmless safety lab (all
fixtures passed), task create → read → delete cleanup, and the unauthenticated
security-API 401 boundary.

- Portal (`golive-admin`): **PASS**
- web, recon, windows, re, reporting (`admin`): **PASS**

No live defects were found in this pass. The remaining operator items are the
GitHub token for the disabled `github` MCP entry and optional policy/release
signing keys.

### 360° pre-production audit and final live rollout (2026-12-18)

- **Fresh-install reproducibility gap fixed (`0e9df5c`):** the repository seeded
  `browser`, `filesystem` and `github` with `npx` packages while the deployed
  image and live databases use `/usr/local/bin/playwright-mcp`,
  `/usr/local/bin/mcp-server-filesystem` and `/usr/local/bin/mcp-server-github`.
  Fresh seeds now use the installed binaries, and startup migrates legacy
  `npx` seed rows in place while preserving extra flags, custom sandbox paths,
  environment variables and the enabled flag; custom rows and other `npx`
  packages are left untouched.
- New regression coverage: isolated-schema fresh-seed integration test, legacy
  migration test (including idempotence and operator-customization
  preservation), argument-migration unit table, and filesystem sandbox
  self-heal test (fresh sentinel, stale host path and custom path).
- Full gate on `0e9df5c`: `/tmp/opencode/final360-verify.log` → `verify: OK`,
  browser E2E **PASS**; `/tmp/opencode/final360-race.jsonl` → **654 passed, 0
  failed, 0 skipped**; cross-module coverage **49.5%**; Biome **0 errors, 0
  warnings, 0 infos** (127 files); TypeScript pass. Aggregate coverage remains
  a measurement, not a claim that every path is covered.
- Rebuilt production binary from clean `0e9df5c` with
  `CGO_ENABLED=0 go build -tags embedui -trimpath`:
  `vcs.revision=0e9df5cce5b3345af298e8bbe0fec6289707fece`,
  `vcs.modified=false`, SHA-256
  `9761279e192087d4ae8dcfd039382efa4149f4f41684e7859095d35abee1432f`.
  This locally deployed binary reports version `dev` (no release-version
  `-ldflags` were set), so the one-click self-update path intentionally remains
  unavailable; the signed-artifact fixtures prove verification logic, **not**
  that this binary has been published as a signed release artifact. Publishing
  a versioned/signed distribution is a separate release-authority step.
- Pre-deploy backup:
  `~/.antifox-release-backups/live-pre-0e9df5c-20261217T215550Z` (six
  `pg_dump -Fc` archives, six state archives, previous binary and verified
  `SHA256SUMS`, 13 entries).
- Deployed to all six nodes by stopping the six units, preserving the binary
  inode (4523103) during in-place replacement, restarting, and reapplying 11
  egress accept rules to each of the five workers. Live checks: all six
  `/api/health` ok, served UI asset matches the embedded export, unauthenticated
  security API 401 on all six, container binary hash matches the build on all
  six, `browser` (25 tools) and `filesystem` (16 tools) MCP `ok` on all six,
  20 SearXNG results from every worker, clean logs with no panics or schema
  errors.
- Authenticated live functional tests passed for portal (`golive-admin`) and
  all five workers (`admin`):
  `/tmp/opencode/final-live-functional-*.log`. Authenticated browser live smoke
  passed on the portal: `/tmp/opencode/live-smoke-final-0e9df5c.log`. The stale
  `qa-live-task` row left by the earlier pre-fix harness was removed through
  the authenticated API; `tasks` is empty on all six databases.
- Rollback: stop `antifox-local` and
  `antifox-worker@web|recon|windows|re|reporting`; restore `portal-previous`
  in place (preserve inode); if state rollback is needed restore the matching
  database and state archives; restart the units and re-run
  `deploy-worker/egress-reapply.sh` for each worker (`WORKER_CONTAINER=...`).
  Verify the restored set with `sha256sum -c SHA256SUMS` in the backup
  directory.

### Subsequent defensive feature validation (2026-12-18)

- Later source changes add a durable single-instance emergency stop, audited
  per-source feed cadence, versioned harmless safety-lab cases, sealed offline
  review evidence, and advisory asset-linked honeypot reviews. The latter
  preserves the stateless preview and does **not** contact targets or change
  runtime guard policy. A trailing second JSON value in a new evidence or
  verdict request is now rejected rather than silently discarded; both paths
  have regression assertions.
- On the then-current source tree, the full disposable-database gate
  `/tmp/opencode/resume-final-verify.log` ended `browser E2E: PASS` and
  `verify: OK`. The post-fix `/tmp/opencode/resume-final-race.jsonl` recorded
  **662 passed, no failures or skips**, with 50.0% cross-package statement
  coverage (`/tmp/opencode/resume-final-cov.out`). Focused honeypot tests
  passed twice under `-race`. Strict Biome lint found 0 errors, warnings or
  infos; i18n key/placeholder parity and documentation links passed.
  `npm run build:static -- --webpack` and the `embedui` Go build both passed.
- The built Go executable had `vcs.modified=true` because this run preceded
  committing the reviewed source. **It was not deployed.** All six live nodes
  remained healthy on `0e9df5c` (binary SHA-256 `9761279e1920…abee1432f`).
  There is no claim of live qualification for the newer source or of exact
  upstream 30-item parity; see [the original-plan audit](ultra-original-plan-audit.md).
  Production release also requires a versioned artifact signed by the
  designated release authority, not the throwaway fixture key.

### Embedded-export release assembly check (2026-12-18)

- The first locally built `81bfa1b` executable lacked the new honeypot-review
  UI: it embedded the ignored `server/webui/dist` export, which differed from
  the current `web/out`. Copying onto the old directory also left six stale
  JavaScript chunks. Neither binary was deployed.
- `scripts/stage-embedded-ui.sh` now stages an exact export, preserves the
  previous generated directory and refuses missing input. Its fixture checks
  replacement, preservation, idempotence and fail-closed input; `verify.sh`,
  the package workflow and local build instructions use the staging step.
  After staging, `diff -qr web/out server/webui/dist` reported no differences,
  and the newly built candidate contains `honeypot-asset-id`, absent from the
  original candidate. The corrected candidate remains **undeployed**.
- Post-fix full gate: `/tmp/opencode/resume-staged-verify.log` →
  `browser E2E: PASS`, `verify: OK`;
  `/tmp/opencode/resume-staged-race.jsonl` → **662 passed**, no failures or
  skips, **50.0%** measured cross-package coverage. The live portal's
  authenticated read-only 13-route smoke also passed
  (`/tmp/opencode/resume-portal-smoke.log`); this tests the **older** deployed
  `0e9df5c` build, not the corrected candidate. All six nodes report healthy,
  the browser and filesystem MCP entries report `ok`, and recent logs have no
  panics.
- These checks do not establish 100% original-plan parity or produce a signed
  versioned release. They do not authorize production promotion.

### Disposable restore rehearsal (2026-12-18)

- All **13** entries in
  `~/.antifox-release-backups/live-pre-0e9df5c-20261217T215550Z/SHA256SUMS`
  passed checksum verification.
- `pg_restore --exit-on-error --no-owner --no-privileges` restored each of
  the six saved database archives to its own disposable database. Each copy
  held **63** public base tables. Applying the current `db/schema.sql` twice
  to the restored portal copy completed without error; it then held **65**
  public base tables. The six copies were dropped afterward. Logs:
  `/tmp/opencode/resume-backup-hashes.log`,
  `/tmp/opencode/restore-*.log` and
  `/tmp/opencode/resume-schema-{first,repeat}.log`.
- This verifies archive readability and schema-script idempotence on a
  restored copy. It does **not** prove that an entire application instance can
  start with restored state/key material, that every row-level invariant
  survived, or that rollback to an older binary is safe after new writes.

### Promotion of the validated candidate and TLS front door (2026-12-18)

- After `verify: OK`, browser E2E PASS, **662** race tests passing and an
  authenticated smoke of the exact binary on disposable state, the
  `559b77f` candidate was promoted to all six local nodes. The shared binary
  was replaced in place preserving inode 4523103; SHA-256 is
  `19232b1ff87736a88bd2e2e2eead69b9da6e8a315c2e77cb861fa246587ba768`
  with `vcs.modified=false`. This is still an **unsigned `dev` build**, not a
  signed release.
- Pre-deploy backup (13 verified entries: six `pg_dump -Fc` archives, six
  state archives, previous binary):
  `~/.antifox-release-backups/live-pre-559b77f-20261218T184811Z`. Deployment
  record: `~/.antifox-release-backups/live-deploy-559b77f-20261218T185110Z.txt`.
- Post-deploy checks: six `/api/health` 200; egress re-applied to all five
  workers; SearXNG returned 20 results from every worker; `browser` (25 tools)
  and `filesystem` (16 tools) MCP `ok` in all six databases; unauthenticated
  security API 401; zero panics since restart.
- The operator authorized a network-facing deployment. A TLS-terminating
  nginx front door (`antifox-ui-tls.service`) listens on `0.0.0.0:8443` and
  forwards only to the loopback portal. Its certificate comes from a local CA
  in `~/.config/antifox/tls` (private keys mode 600, outside git). HTTPS
  `/api/health`, `/login` and an authenticated `/api/auth/login` (token
  issued) return 200, the unauthenticated security API returns 401, and
  plaintext on 8443 is rejected;
  the five workers remain loopback-only. **This is not a public-Internet TLS
  identity** (no ACME/public CA, no domain), and the operator's claim of
  government authorization has no verifiable signed artifact in this
  repository. Administrator accounts must still be protected by the
  operator's password-handling policy.
- The egress allowlist and per-node process isolation were deliberately
  **not** removed by this exposure: a network-reachable UI does not require
  weakening worker-to-controller or child-process boundaries.
