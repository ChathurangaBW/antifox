# ARTEX-Ultra defensive integration ledger

Baseline: AntiFox `dc8acd3` (`v2.1.37` plus deployment documentation) and
ARTEX-Ultra `e71b3b3cc66435c99a406b46b704ac3c57145401`, specifically the
30 entries under “What Ultra adds” in that commit's README.

Status: **all 30 entries are implemented locally on
`feature/ultra-integration` and pass local positive/negative backend, handler,
UI and browser tests where applicable.** This is a local implementation ledger,
not a claim of exact upstream parity: the
[original-plan traceability audit](ultra-original-plan-audit.md) records
specific original behaviors that the narrower defensive integration does
not implement. Nor is this a claim that a production fleet has been
qualified. Six-instance
propagation, staging/portal rollout, non-Linux isolation and target-facing
execution are explicitly listed under **Deployment-Time Notes** below; local
evidence uses disposable PostgreSQL, Linux/bubblewrap and local HTTP/UI
fixtures only. The upstream repository has no published Ultra release, so its
source and documentation were reviewed rather than blindly imported.

| # | Capability | AntiFox integration | Status |
|---|---|---|---|
| 1 | Governed threat-intelligence hub | `db/schema.sql`, intelligence store, server API and review UI | **Complete locally:** sealed source registry, manual and scheduled active pulls, parsed/deduplicated quarantine indicators with a filtered review API, tags, verdict/rollback decisions, signed policy bundles, hash-chained audit timeline, and review UI. Browser E2E covers active feed intake, verdicts and rollback. Cross-source correlation, automatic verdicting and automatic detection activation are deliberately out of scope; indicators remain review data. |
| 2 | Scheduled feed pulls and cursors | Bounded fetcher and per-source scheduler | **Complete locally:** enabled sources are pulled by an opt-in ticker (`ANTIFOX_FEED_SCHEDULER_INTERVAL`, minimum `30s`) or a manual due pass, with request bounds and failure backoff. Per-source cursor, last status/error, audited enable/disable and audited minimum pull interval (5–1440 minutes; existing sources retain the 5-minute default) are stored. HTTP unchanged-subject, TAXII `added_after` and MISP timestamp cursors are exercised by handler tests. The global ticker determines due-check granularity; it is not automatically activated by configuring a source. |
| 3 | MISP intake and TAXII discovery | Bounded MISP/TAXII clients and intake endpoints | **Complete locally:** manual TAXII 2.1 collection discovery, origin-bounded paginated object fetch, collection selection and `added_after` cursor sync; MISP `Attribute` parsing with timestamp-cursor sync through the scheduler. Credentials use the sealed source token. MISP authentication uses the sealed bearer-token credential; mutual-TLS client certificates are outside this local intake scope. |
| 4 | Indicator tags affect verdicts | Intelligence store and `guard/` | **Complete locally:** operators tag quarantined indicators (normalized, bounded, audited); an allow verdict on a malicious-tagged import (or deny on a benign-tagged one) is refused unless the caller explicitly overrides, and the override is audited. Tags never auto-decide a verdict or activate a detection. |
| 5 | Encrypted feed/search credentials | `security/secretbox/`, `server/manager.go`, external per-instance key | **Complete locally:** Brave/Tavily settings are AES-256-GCM sealed at rest; legacy plaintext reads and is sealed on the next write. The feed registry seals HTTP/TAXII/MISP tokens with the same key and the active puller decrypts them only in memory. Source-list responses expose only `auth_token_set` and `auth_token_unreadable`; wrong/missing keys fail closed. Disposable-PostgreSQL browser E2E covers warnings, recovery, rotation and active credentialed pulls. Fleet key rollout is a deployment-time step. |
| 6 | Sigma/YARA/Suricata intake | Parser-only quarantine path | **Complete locally:** bounded metadata parsers for Sigma YAML, YARA rule/meta blocks and Suricata headers/options, with authenticated parse and quarantine endpoints, a review UI, duplicate-digest refusal and browser E2E round-trip. Rules are never compiled, loaded or evaluated. |
| 7 | STIX 2.1 intake | Object-level quarantine path | **Complete locally:** STIX indicator patterns (IPv4/IPv6, domain, URL, email, file hashes) and indicator object values are parsed from a bounded bundle into quarantine. Relationships, malware objects and campaign import are not part of this defensive intake scope. |
| 8 | IOC normalization | Intelligence store | **Complete locally:** values are defanged, normalized, deduplicated per source and stored as review-only indicators. No runtime detection matching exists. |
| 9 | Runtime risk guard | `guard/guard.go`, `intercept/` | **Complete locally:** a bounded 0-100 risk score combines tool class, destructive/exfiltration/host-escape signals, taint and pending first contact. An optional settings threshold asks the operator (or blocks unattended agents) at or above it, and the safety lab exercises it. It is advisory scoring, not a complete runtime policy engine. |
| 10 | Target-artifact execution approval | `guard/`, `engine/tool/`, `server/customtool.go` | **Complete locally:** the guard detects execution of workspace-relative binaries and script artifacts (interpreters, `chmod +x`, `source`, wine/qemu) and requires an operator intercept approval, blocking unattended agents; a settings switch defaults to on. It is a command-text heuristic, not file-provenance tracking. |
| 11 | Optional task namespace sandbox | `engine/tool/process_isolation.go`, workspace tools | **Complete locally:** when enabled, each task's worker receives a 0700 sandbox under the data root as its process-isolation boundary and tool working directory; worker tools reject paths outside it. Planner child processes use the item 12 boundary. All-platform qualification is a deployment-time note. |
| 12 | Credential isolation | Startup configuration and every child-process path | **Complete locally (Linux + bubblewrap/Landlock):** every same-UID child launch requires `ProcessIsolation.PrepareProcess` or deliberately fails closed before spawning. Bash/PTY managed shell, stdio MCP, grep, Python/document extraction/DOCX rendering, runtime tool install/update helpers, version probes, update smoke tests and Windows `taskkill` are covered. Race-enabled canaries prove isolated Bash workspace read/write while a controller file outside it is unreadable, and an isolated stdio MCP fixture completes its handshake while unable to read outside its workspace. Fail-closed paths are not filesystem isolation; macOS/Windows lack a sandbox and refuse child-dependent tools. |
| 13 | Read-only first contact/fail-closed | Guard, task context and UI policy | **Complete locally:** an optional policy keeps new guards to read-only tools until an operator approves the first mutation through the intercept approvals page; unattended agents are blocked. The settings UI exposes the switch and browser E2E persists it. Approval state is in-memory per guard, not persisted in task context. |
| 14 | Per-asset problem-domain coverage | `db/assets.go`, `agent/tools_insert.go`, `server/assets.go` | **Complete locally:** a per-asset coverage table tracks seven problem domains with uncovered/in_progress/covered status through an audited API and an asset-page dialog. It is review metadata and does not drive agent tool selection. |
| 15 | Time-boxed exceptions | `db/intercept.go`, `intercept/intercept.go` | **Complete locally:** intercept rules carry an optional expiry set through an audited policy-only endpoint; expired rules stop matching automatically while remaining listed, and the UI shows/edits expiry. Coverage is intercept-rule exceptions. |
| 16 | Emergency stop/session revocation | Auth, guard and emergency-stop control | **Complete locally (single instance):** an admin-only audited endpoint bumps every session token and disables all intelligence sources in one transaction; the UI requires a reason and signs the caller out. Browser E2E covers the emergency-stop flow. Fleet-wide propagation and stopping in-flight tasks require the deployment procedure below. |
| 17 | Outbound allowlist | `traffic/`, `engine/tool/websearch.go`, worker egress | **Complete locally:** the recording proxy enforces a settings-based host allowlist (exact, `*.suffix`, `*`; enabled with an empty list denies all) before opening a target connection, with an admin UI, validated settings updates, transactional settings audit and browser E2E persistence. It covers proxied traffic, not direct agent egress or web-search provider calls. |
| 18 | Host-escape signals | Guard risk assessment | **Complete locally:** the guard blocks namespace, mount, kernel-module, ptrace, docker/containerd socket and host-kernel path signals, plus `/proc/<pid>/root` or `/ns` reads, before tool execution, and records an audit entry. This is an in-process tool-call check, not an OS-level boundary. |
| 19 | Seven roles and two-person approval | Existing `db/rbac.go`, `server/rbac_enforce.go`, `db/security_approvals.go`, proposal/validation transitions | **Complete locally:** seven system roles use AntiFox's existing accounts and mandatory scoped RBAC. Immutable proposal and validation-plan revisions require distinct two-person approval through real endpoints. An approved in-window validation plan executes harmless in-process measured checks and persists per-case results with transactional audit. Browser E2E creates revisions and approves with two separate approver sessions, then executes and closes evidence. No target-facing execution occurs. |
| 20 | Auditable security decisions | `db/audit.go`, server audit and verified actor context | **Complete locally:** votes, revisions, handoffs, recorded validation execution, intercept decisions and security-settings mutations write actor-attributed rows; transactional paths use the same transaction as the mutation and roll back on audit failure. Intelligence import/verdict/rollback, intercept rules, RBAC mutations and password changes are covered, as are redacted query/export APIs and UI controls. Browser E2E covers settings audit, intake, two-approver flow, gate evaluation, execution, audit export/display and emergency stop. Audit records describe decisions; they do not activate runtime detection policy. |
| 21 | Hash-chained behaviour timeline | Append-only redacted event store | **Complete locally:** sealed segments chain digests of security audit rows; verification detects edited or deleted rows and broken segments; review UI lists segments and chain status, and browser E2E seals a segment. Details are never copied into the chain, and sealing never changes or replays policy. Sealing is explicit rather than a background job. |
| 22 | Untrusted-content taint | Guard post-tool and next pre-tool hooks | **Complete locally:** results from web, file, knowledge, traffic and MCP tools taint the task guard; subsequent mutating calls require an operator intercept approval (or are blocked in unattended mode) while read-only tools stay available. Taint is in-memory per guard and does not track individual content flows. |
| 23 | Honeypot assessment | Asset evidence and guard | **Partial locally:** a bounded advisory scorer (known honeypot products, identical banners, default credentials, OS mix, broad exposure) retains its stateless preview endpoint. Authorized operators can also link supplied evidence to an existing asset, seal and audit it, list metadata, reopen it with digest and score verification, and record one audited reviewer verdict and reason. Historical reviews survive asset deletion without blocking it; the UI and disposable-DB/browser tests cover this review workflow. No target is contacted; neither score nor verdict is consumed by a runtime guard or blocks later calls. Evidence restore requires the original instance key. |
| 24 | Local-model gateway presets | `server/llmpool.go`, LLM settings UI | **Complete locally:** a read-only preset catalog for Ollama, vLLM, LM Studio and llama.cpp fills the OpenAI-compatible profile form with loopback endpoints. Selecting a preset contacts nothing; the operator still saves and tests the profile. |
| 25 | Adversarial safety lab | Harmless fixtures against the real guard | **Complete locally:** 19 stable, versioned harmless scenarios assert both guard action and minimum advisory risk, including destructive commands, exfiltration, host-escape paths, ordinary calls, taint, first contact and bounded reasons; an authenticated endpoint and UI report measured scores. This is a hook-only measurement harness, not a fuzzer, tool executor or target test; matching the original scenario catalog is not proven. |
| 26 | Approved detection validation | Validation plans and measured results | **Complete locally:** approved in-window plans run harmless in-process control checks (isolation refusal, audit redaction, signed-bundle tamper detection, parser quota, TAXII path boundary) and persist measured per-case results with audit counts. No target-facing tests or detection activation exist. |
| 27 | CSV/JSONL/Syslog connectors and stop conditions | Bounded parser and sealed offline evidence registry | **Complete locally:** a bounded parser normalizes pasted CSV, JSONL and syslog evidence (RFC5424/3164) into review records; malformed rows and field/record/size limits are errors. An authorized operator may seal and store evidence against an approved open validation handoff, list metadata and reopen verified records after closure. The immutable validation revision carries stop conditions; closing or cancelling the handoff persists an operator reason. Browser E2E checks the real API/UI. The existing preview-only endpoint remains stateless. No collection daemon, running test, or automatic stop-condition evaluation exists; recovery of sealed content requires the original instance `secret.key`. |
| 28 | Security evolution workflow | Reviewed proposal and policy-release workflow | **Complete locally:** immutable proposals and validation plans support creation, revision, distinct two-person decisions, release-request handoffs and advisory gate evaluation (current approved revision, two-person approval, handoff, unexpired signed bundle, verified audit timeline). Release activation is a separate reasoned admin action and restrict-only; no automatic policy deployment occurs. |
| 29 | Regression gate and signed version diff | Lab, validation and immutable release payloads | **Complete locally:** normalized HTTP contract snapshots from baseline/current runs are strictly parsed, compared (removed contract or changed status is a regression), ECDSA-signed and verified; `cmd/versiondiff` also verifies signed input snapshots and exits nonzero on regressions. The shared runtime fixture sweeps 334 baseline/current contracts with 0 status/schema regressions and 11 additive schema changes. This is selected-contract coverage, not every API route. |
| 30 | Signed policy bundle and key rotation | Separate policy trust and node-side verification | **Complete locally:** strict ECDSA/Ed25519 detached-signature verification over bounded bundles with duplicate-key, unknown-field and expiry checks; exact signed bytes are retained for re-verification. A trusted-key set (`ANTIFOX_POLICY_PUBLIC_KEY(S)`) supports rotation windows with fingerprint review, and pinned-key signed trust manifests are recorded. Admin-only, reasoned, revocable activation enforces **deny/ask only** (allow entries are discarded) in newly created guards and fails closed on unreadable state. Per-node public-key provisioning is the deployment step described below. |

## Local verification evidence (2026-12-17)

All commands below ran on `feature/ultra-integration` with fresh disposable
PostgreSQL databases created and dropped after each run. Secret material was
generated only for tests and never written to the repository.

- `scripts/verify.sh` with `ANTIFOX_PG_DSN`, `ANTIFOX_E2E_PG_DSN` and
  `ANTIFOX_E2E_FRESH_WEB=1`: **`verify: OK`** and **`browser E2E: PASS`**.
  It ran `go vet ./...`, `go test -p 1 -count=1 ./...` (27 tested packages
  passed), doc-link checks, signed artifact/release fixtures, i18n key parity,
  web typecheck and the Playwright security E2E.
- Full race gate:
  `go test -race -p 1 -count=1 -timeout 10m ./...` on a disposable database:
  **exit 0**, all tested packages passed with the race detector enabled
  (`antifox/db`, `antifox/server`, `antifox/engine/tool`, `antifox/engine/mcp`,
  `antifox/guard`, `antifox/traffic`, `antifox/security/...`,
  `antifox/selfupdate`, `antifox/report`, `antifox/knowledge` and the rest).
- Baseline/current live HTTP comparison against `/tmp/...` baseline worktree
  `dc8acd3` with separate disposable databases: baseline 334 contracts,
  current 334 contracts, 11 additive schema changes, 0 regressions, signed
  `versiondiff` report `Verified OK`. The 11 changes are new response fields
  on `/api/audit/logs`, `/api/rbac/metadata` and `/api/settings`; no status
  changed. Full details are in `docs/ultra-http-comparison.md`.
- Targeted handler/package tests exercise all local ledger rows, including
  transactional audit rollback, sealed credential recovery, active feed pulls,
  TAXII/MISP cursors, policy activation/revocation, two-person revisions,
  validation execution, emergency stop, timeline tamper detection, guard
  behaviours, safety lab, parser bounds, RBAC route coverage and process
  isolation canaries. `TestHTTPBaselineSettingsAndSearch` is the shared
  baseline/current runtime parity fixture.

### Security and API guardrails retained

- All seven system roles use the existing AntiFox account store; there is no
  second account database or scanner-evidence importer/UI/API.
- `/api/v1/security` enforces mandatory scoped permissions even when legacy
  RBAC enforcement is off. `intercept:policy` gates policy editing and
  `intercept:write` gates individual pending decisions; neither is granted to
  custom roles by default. Pending decisions do not grant `security:write`.
- Existing search, settings, intercept, `requireAuth`, account, six-database,
  activity-redaction, release-signing authority, worker-image and skill
  exclusions remain intact. Ultra routes and UI are additive/optional.
- Secret audit details are redacted before export. Each instance keeps its
  AES-256-GCM key in `data/secrets/secret.key` (mode 0600) outside PostgreSQL;
  a missing/wrong key disables the affected provider/source rather than
  returning ciphertext or regenerating reusable plaintext.
- Approval and validation execution records are review/evidence metadata;
  activation of a verified policy bundle is a separate explicit admin action.
- Linux child-process isolation is implemented with bubblewrap where it can
  run, and with an unprivileged Landlock ruleset (system runtime read/execute,
  workspace read/write, no controller paths or inherited secrets) where a
  nested mount namespace is unavailable. Unsupported or unavailable isolation
  fails closed. Fail-closed paths are not claimed as filesystem isolation.

## Deployment-Time Notes (non-blocking local rollout prerequisites)

1. **Six-instance / portal / staging qualification:** run the deployment
   smoke and migration checks against the real staging/portal and all six
   instances. Verify signed policy public keys, trust manifests, emergency
   stop propagation and audit export on every node. Local tests prove
   single-instance and handler behavior; they do not claim fleet runtime
   validation. Provision each node's `ANTIFOX_POLICY_PUBLIC_KEY(S)` (and
   pinned trust-manifest key where used) in deployment config.
2. **Per-platform isolation:** Linux hosts need either a working bubblewrap
   (`bwrap`) or Landlock support, plus a writable, private per-instance
   data/secrets directory. The app probes bubblewrap once and otherwise uses
   Landlock, which also works inside rootless containers whose procfs is a
   locked mount. macOS/Windows have no sandbox implementation; child-dependent
   tools fail closed there until a platform boundary is provisioned. This is
   intentional, not an unisolated fallback.
3. **Feed scheduler and credentials:** set
   `ANTIFOX_FEED_SCHEDULER_INTERVAL` (for example `5m`, minimum `30s`) on
   nodes that should poll feeds; otherwise use the manual due pass. Back up
   each node's `secret.key` separately and rotate feed tokens through the
   source credential endpoint. Live feed smoke traffic should use staging
   endpoints; local E2E uses a loopback HTTP/TAXII fixture.
4. **Executed checks and target-facing actions:** validation execution runs
   harmless in-process control checks only. If production policy requires
   external target tests or runtime detection matching, schedule a separate
   reviewed qualification; it is not part of this defensive branch.
5. **Binary rollback:** an older binary cannot read `enc:v1:` values. For a
   downgrade, stop writes, record the approved post-snapshot loss boundary,
   verify and restore a pre-upgrade PostgreSQL snapshot plus the matching
   pre-upgrade binary, and never point a baseline binary at a database
   containing `enc:v1:` values.

## Acceptance constraints for any future change

- Do not weaken mandatory `/api/v1/security` route permissions, transactional
  audit rollback, credential sealing, or fail-closed child-launch boundaries.
- Do not add a second account database or reintroduce the removed
  scanner-evidence importer/UI/API.
- New policy-bundle activation must remain explicit, reasoned, revocable,
  audit-covered and restrict-only (`deny`/`ask`; discard `allow`).
- Any new UI strings must be added to `en-US`, `zh-TW` and `zh-CN` locale
  files; `scripts/verify.sh` checks key/placeholder parity.
- Keep baseline/current runtime comparison fixture in sync with
  `server/http_baseline_comparison_test.go`; regressions or changed statuses
  must fail `cmd/versiondiff`.
