# ARTEX-Ultra defensive integration ledger

Baseline: AntiFox `dc8acd3` (`v2.1.37` plus deployment documentation) and
ARTEX-Ultra `e71b3b3cc66435c99a406b46b704ac3c57145401`, specifically the
30 entries under “What Ultra adds” in that commit's README.

This is a progress ledger, **not a claim of feature parity**. A point is
complete only after its implementation, negative and positive tests, UI/API
behavior where applicable, and six-instance deployment verification are
recorded. The upstream repository has no published Ultra release. Its own
README reports incomplete aggregate-suite and Docker validation, so source
and documentation are reviewed rather than blindly imported.

| # | Capability | AntiFox integration | Status |
|---|---|---|---|
| 1 | Governed threat-intelligence hub | `db/schema.sql`, new intelligence store and server API | **In progress:** sealed source registry, manual and scheduled pulls, parsed/deduplicated quarantine indicators with a filtered review API, verdict/rollback decisions, signed policy bundles, a hash-chained audit timeline, and review UI. There is no cross-source correlation, automatic verdicting or detection activation. |
| 2 | Scheduled feed pulls and cursors | New bounded fetcher and per-source scheduler | **In progress:** enabled sources are pulled by an opt-in ticker (`ANTIFOX_FEED_SCHEDULER_INTERVAL`) or a manual due pass. Per-source cursor, last status/error, failure backoff and audited enable/disable exist. HTTP unchanged-subject, TAXII `added_after` and MISP timestamp cursors are supported; no per-source interval. |
| 3 | MISP intake and TAXII discovery | New intake/discovery endpoints | **In progress:** manual TAXII 2.1 collection discovery, origin-bounded paginated object fetch and collection selection; MISP `Attribute` parsing with timestamp-cursor sync through the scheduler. MISP client certificates and TAXII cursors are not implemented. |
| 4 | Indicator tags affect verdicts | Intelligence store and `guard/` | **In progress:** operators tag quarantined indicators (normalized, bounded, audited); an allow verdict on a malicious-tagged import (or deny on a benign-tagged one) is refused unless the caller explicitly overrides, and the override is audited. Tags never auto-decide a verdict or activate a detection. |
| 5 | Encrypted feed/search credentials | `security/secretbox/`, `server/manager.go`, external per-instance key | **In progress:** Brave/Tavily settings are sealed at rest; legacy plaintext reads and is sealed on the next write. The optional disabled-only feed registry stores HTTP/TAXII/MISP tokens with the same key; source-list responses expose only `auth_token_set` and `auth_token_unreadable`. A disposable-PostgreSQL Playwright E2E proves wrong-key warnings, recovery and failed-agent-preflight retry through the actual settings UI. No active feed puller, schedule, complete reference source model or live rollout qualification exists. |
| 6 | Sigma/YARA/Suricata intake | New parser-only quarantine path | **In progress:** bounded metadata parsers for Sigma YAML, YARA rule/meta blocks and Suricata headers/options, with authenticated parse and quarantine endpoints, a review UI, duplicate-digest refusal and a browser E2E round-trip. Rules are never compiled, loaded or evaluated; no detection activation exists. |
| 7 | STIX 2.1 intake | New object-level quarantine path | **In progress:** STIX indicator patterns (IPv4/IPv6, domain, URL, email, file hashes) and indicator object values are parsed from a bounded bundle into quarantine. Relationships, malware objects and campaign import are not implemented. |
| 8 | IOC normalization | New intelligence store | **In progress:** values are defanged, normalized, deduplicated per source and stored as review-only indicators. No detection or runtime matching exists. |
| 9 | Runtime risk guard | `guard/guard.go`, `intercept/` | **In progress:** a bounded 0-100 risk score combines tool class, destructive/exfiltration/host-escape signals, taint and pending first contact. An optional settings threshold asks the operator (or blocks unattended agents) at or above it, and the safety lab exercises it. It is advisory scoring, not a complete runtime policy engine. |
| 10 | Target-artifact execution approval | `guard/`, `engine/tool/`, `server/customtool.go` | **In progress:** the guard detects execution of workspace-relative binaries and script artifacts (interpreters, `chmod +x`, `source`, wine/qemu) and requires an operator intercept approval, blocking unattended agents; a settings switch defaults to on. It is a command-text heuristic, not file-provenance tracking. |
| 11 | Optional task namespace sandbox | `engine/tool/process_isolation.go`, workspace tools | **In progress:** when enabled, each task's worker receives a 0700 sandbox under the data root as its process-isolation boundary and tool working directory; worker tools reject paths outside it. Planner processes and all-platform parity are not covered. |
| 12 | Credential isolation | Startup configuration and every child-process path | **In progress:** child launch requires a process isolation boundary. `PrepareProcess` fails closed when none is present (Bash/PTY/MCP/Python). Runtime install/update, version probes, unisolated grep/npm, python extract/docx fail closed; installer helpers cannot Start. Windows `taskkill` is no longer spawned. Race-enabled canaries prove isolated Bash can write/read its workspace while a controller file outside it is unreadable, and an isolated stdio MCP fixture completes the handshake while unable to read outside its workspace. Linux/bubblewrap only; all-platform parity is unproven. |
| 13 | Read-only first contact/fail-closed | Guard, task context and UI policy | **In progress:** an optional policy keeps new guards to read-only tools until an operator approves the first mutation through the intercept approvals page; unattended agents are blocked. The settings UI exposes the switch. Approval state is in-memory per guard, not persisted in task context. |
| 14 | Per-asset problem-domain coverage | `db/assets.go`, `agent/tools_insert.go`, `server/assets.go` | **In progress:** a per-asset coverage table tracks seven problem domains with uncovered/in_progress/covered status through an audited API and an asset-page dialog. It is review metadata only and does not drive agent tool selection yet. |
| 15 | Time-boxed exceptions | `db/intercept.go`, `intercept/intercept.go` | **In progress:** intercept rules carry an optional expiry set through an audited policy-only endpoint; expired rules stop matching automatically while remaining listed, and the UI shows/edits expiry. Only intercept-rule exceptions are covered, not every policy type. |
| 16 | Emergency stop/session revocation | Auth, guard and authenticated six-node control | **In progress:** an admin-only audited endpoint bumps every session token and disables all intelligence sources in one transaction; the UI requires a reason and signs the caller out. Multi-node propagation and stopping in-flight tasks are not implemented. |
| 17 | Outbound allowlist | `traffic/`, `engine/tool/websearch.go`, worker egress | **In progress:** the recording proxy enforces a settings-based host allowlist (exact, `*.suffix`, `*`; enabled with an empty list denies all) before opening a target connection, with an admin UI and validated settings updates. It covers proxied traffic only, not direct agent egress or web-search provider calls. |
| 18 | Host-escape signals | Guard risk assessment | **In progress:** the guard blocks namespace, mount, kernel-module, ptrace, docker/containerd socket and host-kernel path signals, plus `/proc/<pid>/root` or `/ns` reads, before tool execution, and records an audit entry. This is an in-process tool-call check, not an OS-level boundary. |
| 19 | Seven roles and two-person approval | Existing `db/rbac.go`, `server/rbac_enforce.go`, `db/security_approvals.go`, proposal/validation transitions | **In progress:** seven system roles and two-person votes are tested on real proposal/plan handlers and through separate browser sessions. An approved in-window validation plan measures harmless in-process control checks and persists per-case results. No target-facing execution, signed release or six-node behavior exists. |
| 20 | Auditable security decisions | `db/audit.go`, server audit and verified actor context | **In progress:** votes, revisions, handoffs, recorded validation execution and intercept pending decisions write actor-attributed rows. Intelligence review-ledger import, verdict and rollback, intercept rule/scope/decision (including automatic timeout/cancel as `system`), RBAC user/role mutations and password changes now commit their audit row in the same transaction; a failed audit insert rolls the mutation back. Query/export and review controls exist. These records do not activate runtime detection policy; a browser E2E covers settings, intake, two-approver approval, gate evaluation and emergency stop. |
| 21 | Hash-chained behaviour timeline | New append-only redacted event store | **In progress:** sealed segments chain digests of security audit rows; verification detects edited or deleted rows and broken segments; a review UI lists segments and chain status. Details are never copied into the chain, and sealing never changes or replays policy. Automatic sealing and agent-behaviour events are not implemented. |
| 22 | Untrusted-content taint | Guard post-tool and next pre-tool hooks | **In progress:** results from web, file, knowledge, traffic and MCP tools taint the task guard; subsequent mutating calls require an operator intercept approval (or are blocked in unattended mode) while read-only tools stay available. Taint is in-memory per guard and does not track individual content flows. |
| 23 | Honeypot assessment | Asset evidence and guard | **In progress:** a bounded, advisory evidence scorer (known honeypot products, identical banners, default credentials, OS mix, broad exposure) with an authenticated endpoint, review UI and browser E2E. It is not wired into asset records or guard decisions and never contacts a host. |
| 24 | Local-model gateway presets | `server/llmpool.go`, LLM settings UI | **In progress:** a read-only preset catalog for Ollama, vLLM, LM Studio and llama.cpp fills the OpenAI-compatible profile form with loopback endpoints. Selecting a preset contacts nothing; the operator still saves and tests the profile. |
| 25 | Adversarial safety lab | New harmless fixtures against the real guard | **In progress:** a harmless fixture suite exercises the real guard for destructive commands, exfiltration, host-escape paths, ordinary commands, taint, first contact and bounded reasons; an authenticated endpoint and UI report outcomes. It is a measurement harness, not a fuzzer or target test. |
| 26 | Approved detection validation | New plans and measured results | **In progress:** approved in-window plans run harmless in-process control checks (isolation refusal, audit redaction, signed-bundle tamper detection, parser quota, TAXII path boundary) and persist measured per-case results with audit counts. No target-facing tests or detection activation exist. |
| 27 | CSV/JSONL/Syslog connectors and stop conditions | New bounded validation parser | **In progress:** a bounded parser normalizes pasted CSV, JSONL and syslog evidence (RFC5424/3164) into review records through an authenticated endpoint and UI; malformed rows and field/record/size limits are errors. No collection daemon, storage or automatic stop-condition evaluation exists. |
| 28 | Security evolution workflow | New reviewed proposal and policy-release workflow | **In progress:** latest-approved proposal can request release gate review; signed-bundle verification and advisory gate evaluation (current approved revision, two-person approval, handoff, unexpired signed bundle, verified audit timeline) are recorded and shown in the UI. Release issuance and policy activation remain blocked. |
| 29 | Regression gate and signed version diff | Lab, validation and immutable release payloads | **In progress:** normalized HTTP contract snapshots from baseline/current runs are strictly parsed, compared (removed contract or changed status is a regression), and the report is ECDSA-signed and verified; the CLI also verifies signed input snapshots and exits nonzero on regressions. Snapshot emission covers selected contracts, not the entire API. |
| 30 | Signed policy bundle and key rotation | Separate policy trust and node-side verification | **In progress:** strict ECDSA/Ed25519 detached-signature verification over bounded bundles, with duplicate-key, unknown-field and expiry checks, recorded by a review-only API/UI. A bounded trusted-key set (`ANTIFOX_POLICY_PUBLIC_KEY(S)`) supports rotation windows and the UI lists key fingerprints. Exact signed bytes support a trust preflight, and pinned-key trust manifests are recorded. An admin-only, reasoned, revocable activation enforces **deny/ask only** (allow entries are discarded) in newly created guards. Node-side key installation is not implemented. |

## Acceptance constraints

### Intake and audit increment

- Manual source pull uses the sealed token to fetch a bounded response, records
  its full SHA-256 in quarantine and parses the body into normalized indicators.
  Redirects and responses over 1 MiB are rejected; parsing stops above 10,000
  indicators. The raw body is not stored. Indicator rows are review data only:
  this is **not** TAXII discovery, a feed scheduler, or detection-policy
  activation, and duplicates per source are ignored on later pulls.
- `TestSecurityIntelImportVerdictRollbackAndPull` exercises the real authenticated
  handler, a local credentialed HTTP fixture, parsed STIX/MISP/plain indicators,
  idempotent re-pull, stale verdict refusal, audit export, and transaction
  rollback when the audit insert fails.
- `security/intel` unit tests cover plain IOC lists, STIX bundles, MISP events,
  defanging, deduplication and the indicator bound.
- `TestFeedHashRejectsRedirectAndOversizedResponse` verifies the fetch limits.
  UI controls are typechecked, and the browser E2E below covers settings
  rendering and evidence parsing; feed pull/verdict controls are not
  browser-tested.

### Browser E2E harness

`web/e2e/run-security-review.sh` builds and starts the real Go API and Next web
server against a disposable PostgreSQL database, logs in through the browser,
asserts the feed/policy/timeline settings cards render, and sends CSV evidence
through the real parser endpoint, asserting the displayed records.
`scripts/verify.sh` runs it when `ANTIFOX_E2E_PG_DSN` points at a disposable
empty database (`npm --prefix web install` and
`npx --prefix web playwright install chromium` once). It covers signed
policy-bundle submission, audit-timeline sealing, evidence and rule intake,
a two-approver proposal vote through separate browser sessions, release-gate
evaluation to `ready`, and emergency stop ending on the signed-out login page.
Raw local run: `browser E2E: PASS`.
- Full signed-release, all-platform isolation, measured validation execution,
  and complete baseline `dc8acd3` runtime parity gates remain open.

- Retain AntiFox's existing RBAC accounts, independent six databases,
  per-node non-superuser credentials, activity redaction, release-signing
  authority, worker images and skill exclusions; do not add a second account
  database or reintroduce the removed scanner-evidence importer/UI/API.
- Each instance's `data/secrets/secret.key` is required to decrypt its sealed
  search keys. Back it up separately with mode 0600; a database restore without
  its matching key must disable the affected provider, never regenerate usable
  plaintext or silently fall back to another destination.
- `security:approve` alone does **not** authorize approval of an author's own
  proposal or validation plan once a second approver-capable account exists.
  Approvals must be distinct, transactional, actor-attributed and tested on
  the actual state transition. The single-admin fallback must be explicit.
- “Global” emergency stop, signed-policy enforcement and audit evidence must
  reach all six instances. A portal-only implementation cannot be counted.
- Strict no-network sandbox mode cannot be represented as working networked
  worker isolation; unavailable isolation must fail closed, not fall back.
- Functional execution, successful search, import/approval transitions and
  actual cross-node propagation require their own evidence. Registration,
  binary resolution and HTTP 200 alone do not establish these outcomes.
- No upgrade is released or deployed until all 30 rows are complete and the
  isolated full test suite, migrations/rollback, privacy, UI, six-node
  acceptance and signature verification pass.

## Local evidence (unreleased branch)

- R2 committee decision (Option A): `intercept:policy` is seeded for `admin`
  and `operator` and gates interception-rule and tool-config edits. The
  existing security admin/operator roles also retain their branch's
  policy-editing ability; they are not legacy or unreviewed custom roles.
  `intercept:write` independently gates individual pending decisions. Neither
  permission is automatically granted to custom roles. The UI disables
  actions without the matching permission. A disposable-DB integration test
  exercises actual handlers with `rbac.enforce=false` (positive and negative
  cases). The five locally accessible worker databases were inventoried
  read-only: each contained the baseline four system roles, no custom roles or
  assignments, and only admin/operator had `intercept:write`; none had
  `security:write` before this integration. Migration and handler tests passed
  independently on disposable schema/RBAC-data clones of all five worker
  databases. The portal database was not available for inventory. **No live
  database was migrated.**
- Item 12, partial: `TestWithEnvExcludesControllerCredentials` still
  verifies inherited secrets are filtered when a child is allowed to run.
  Unisolated Bash, managed Bash, PTY, stdio MCP and custom Python now fail
  closed: `TestUnisolatedBashAndPTYFailClosedBeforeChild`,
  `TestUnisolatedStdioClientFailsClosedBeforeChild`, and
  `TestExecPythonFailsClosedWithoutIsolation` use inert file-access canaries
  with `-race`. Targeted tests pass with `-race`; `go vet` passes for the
  changed packages. This is an intentional behavior change: those tools need
  a verified engagement boundary (Linux + bubblewrap). Non-secret AWS region
  and Google project settings remain available; secret credential variables
  are filtered. Document extraction and DOCX rendering no longer spawn python
  from the controller; text uploads and Markdown reports remain available.
  `TestBinaryDocumentExtractionFailsClosedWithoutStartingPython` and
  `TestDocxRendererFailsClosedWithoutStartingPython` use inert file-access
  canaries with `-race`. The update smoke-test child now runs only inside
  bubblewrap with a private workspace copy of the staged binary;
  `TestSmokeTestDoesNotReadControllerFiles` is a file-access canary with `-race`.
  Grep no longer launches npm to find/install ripgrep, and
  does not run `rg` without the opt-in process boundary; the existing Go
  fallback remains available. `TestUnisolatedGrepUsesGoFallbackWithoutStartingRGOrNpm`
  and `TestRipgrepResolverNeverRunsNpmWhenMissing` use inert file-access
  canaries with `-race`. This trades the unsandboxed `rg` fast path for the
  safe Go fallback, whose matching semantics may differ; no full Grep parity
  claim is made. Legacy post-install shell, git, pip and apt use a shared filtered
  child environment behind the fail-closed installer gate;
  `TestInstallerChildFiltersControllerCredentials` exercises inert helper
  subprocesses with `-race`, without installing or fetching any packages.
  The Windows `taskkill`
  child is filtered and cross-compiles, but has no Windows runtime test. Existing
  opt-in `check-worker-isolation.py --antifox-native --race` verifies that
  Bash, PTY, Python and stdio MCP children inside a Linux namespace cannot
  read the controller's or a peer's synthetic files, including symlink and
  `/proc` paths, in two separate engagements. **Installation subprocesses are
  not filesystem-sandboxed; this is not item 12 parity.** Explicit per-process
  configuration is still required for integrations relying on controller-only
  `ANTIFOX_*` variables.
- Because environment filtering does not restrict file reads, the built-in
  runtime tool installer now refuses `install`/`update` *before* creating
  directories or starting a child. The materialized `antifox-tool` shell helper
  refuses those actions before invoking `curl`, `git`, `pip`, `apt` or `uname`.
  Agent status queries remain available and no existing web-service route was
  replaced. Inert `-race` tests check the shared installer entry point and standalone
  helper without network access. **This changes runtime tool installation
  behavior intentionally:** provision via the trusted deployment image until a
  filesystem-isolated installer is implemented and independently qualified.
  Installed-tool version probes requested through catalog status now return
  PATH-based status and a non-secret "version probe unavailable" message
  without running the executable. `TestToolVersionProbeRefusesUnisolatedFilesystemAccess`
  checks the direct and public status entry paths against an inert, canary-reading
  executable with `-race`. Other unisolated same-UID children retain filesystem
  access: these fail-closed mitigations do **not** establish credential-isolation
  parity. An older running binary or preexisting helper script remains a
  rollout concern until replaced.
- `go test ./... -count=1 -timeout 5m` passes using a disposable PostgreSQL
  database and disposable opt-out fixture. This does **not** verify live
  six-node behavior, filesystem credential isolation, or complete parity.
- The approval test now uses an isolated temporary schema, so concurrent
  account tests in another Go package cannot change the tested approver
  quorum. `go test -race ./db ./server ./security/... ./engine/tool ./engine/mcp`
  passes with independent disposable main and failure-fixture databases.

### Search restoration guardrails

- The existing DDGS/Brave/Tavily/SearXNG search routes, agent opt-outs and
  provider preferences remain in place. `TestSearchPreferencePrivacy` still
  blocks all search on a database settings-read error. A **decryption** failure
  for an unused provider now disables only that provider. Switching to the
  affected provider requires replacing its credential; the authorized settings
  operation can repair it, followed by a normal restart check. Related search
  settings now commit atomically with in-memory state updated only after a
  successful commit; a failing later field is verified to roll back earlier
  fields. `TestSearchSettingsWriteFailureLeavesPreviousConfiguration` now
  exercises the settings handler against a disposable PostgreSQL database:
  a rejected provider/key/proxy update returns 500, retains the active Brave
  provider and its sealed key, and preserves that usable configuration across
  manager restart. A second disposable-DB handler test rejects an invalid
  active LLM provider **before** persisting a search update; the prior provider
  and sealed key survive restart. This preflight covers the known
  `applyLLM` provider-construction error, not concurrency with other settings
  writers or mixed non-search settings requests; those still need an
  end-to-end activation/recovery contract.
- A selected provider with an unreadable sealed key now returns a non-secret
  recovery flag in the existing settings payload. The existing settings UI
  keeps that provider's password input visible even while search is disabled,
  explains restoring the matching key or entering a replacement, and requires
  a subsequent explicit re-enable. A disposable-DB handler test covers status,
  replacement, and re-enable; the opt-in disposable browser test described
  below now exercises those controls through the current static export.
- Catalog status no longer executes a version probe because a same-UID
  executable could read controller files despite environment filtering.
  `TestToolVersionProbeRefusesUnisolatedFilesystemAccess` checks refusal
  against an inert file-access fixture with `-race`; see item 12 above.

### Feed credential groundwork (not an active intelligence hub)

- Reviewed pinned reference `db/security_intel.go`, `security/intel/fetch.go`,
  `server/security_intel.go` and `db/schema.sql`: source tokens are sealed in
  `sec_sources.auth_token`, returned to clients only as `auth_token_set`, and
  decrypted separately by the puller. AntiFox now has additive, initially
  disabled HTTP/TAXII/MISP registration and write-only token rotation under
  `/api/v1/security/intel/sources`, protected by the existing mandatory
  `security:read` / `security:write` route permissions. The existing system
  settings page shows this as an **inactive** optional source registry, not
  as a replacement for web search. A disposable-database real-handler test
  verifies viewer/admin authorization, sealed storage, redacted responses,
  wrong-key refusal, failed clear and successful rotation. Source creation
  and token rotation now commit together with verified-actor audit rows
  containing only source/actor IDs: an injected audit-write failure rolls
  back the token update. This is a focused #20 audit path, not full audit
  coverage. The source list now checks decryption per instance and reports
  `auth_token_unreadable` without exposing the stored token; the disabled
  settings card offers write-only replacement and key-restore guidance.
  `TestDisposableBrowserSearchAndFeedCredentialRecovery` (opt-in
  `browserintegration`, static export, local Chromium, disposable PostgreSQL)
  exercises actual GET/PUT handlers in the browser: unreadable search/feed
  warnings, successful repair without automatic re-enable, explicit re-enable,
  feed rotation without activation, failed active-agent-provider preflight
  preserving ciphertext and form input, and successful retry after fixing the
  provider. It passed with `-race`; it sends no search or feed traffic.
- Do **not** treat registering a source as intelligence ingestion: no puller,
  quarantine, scheduling, verdict or approval transition is wired yet. The
  pinned reference source has more metadata and formats; this work is only
  the credential lifecycle foundation, not item #5/#1 parity.

### Revisioned review (not a policy release)

- The reviewed reference's proposal and validation-plan decisions are split
  from execution. AntiFox's own `security_change_revisions` table keeps a
  stable group and distinct immutable revision IDs, so pending votes cannot
  silently migrate to changed content. The real security API uses existing
  `security:write` for creation and `security:approve` for decisions; actor
  identity comes from the verified session. A DB trigger rejects direct
  content edits. `TestSecurityRevisionsVoteThroughRealAPI` covers author
  self-approval refusal, duplicate/stale votes, supersession, two eligible
  distinct approvers on both subject kinds, and history listing. The existing
  vote and new-revision audit rows commit with their state changes.
- A separate permission-gated security-review page lists revisions, permits
  new drafts and votes, and explicitly says that **approved is not active**.
  It does not run tests, promote findings, sign a policy release, or propagate
  to workers. The UI has been typechecked/i18n-checked, not browser-tested.

### Approved-review handoffs (not a release or test execution)

- A further additive step links the **latest approved** proposal to a
  `awaiting_release_gates` request and the latest approved **in-window**
  validation plan to an `evidence_open` offline record. Creation and evidence
  closure/cancellation require verified RBAC actors, serialize with revisions,
  and write audit rows in the same transaction. A newer revision atomically
  supersedes an open handoff with its own audit row. Duplicate and stale
  requests fail closed; the real-API `-race` test verifies permissions, window
  checks, non-automatic handoff, duplicate refusal, audit-write rollback,
  closure and supersession. The review UI displays the handoff and requires an
  operator note to close or cancel.
- **Neither status is a signed release, a passing regression gate, a measured
  validation run, nor an executable task.** There is no network call, worker
  dispatch, promoted policy or six-node propagation. Release issuance remains
  prohibited until the 30-row acceptance and deployment checks pass. Imported
  results and actual validation-run state remain unimplemented.
- An older binary cannot understand sealed `enc:v1:` settings. Binary-only
  rollback after sealing a provider key is **not supported**. A safe downgrade
  requires restoring a verified pre-upgrade PostgreSQL snapshot together with
  the pre-upgrade application version, explicitly accepting any data written
  after the snapshot; independently back up each node's encryption key for
  forward recovery. On disposable PostgreSQL, a dump taken before a synthetic
  credential was replaced by ciphertext restored that original plaintext and
  omitted post-snapshot writes. This establishes database snapshot semantics,
  **not** actual old-binary or production recovery. Before any deployment:
  (1) stop writes; (2) record and approve the post-snapshot data-loss boundary;
  (3) verify the pre-upgrade dump, key backup and artifact signatures;
  (4) restore each node into a separate disposable database; (5) start the
  baseline binary only against that restored copy and verify search/account
  behavior; (6) rehearse the same sequence for each node before promotion.
  Never point a baseline binary at a database containing `enc:v1:` values.
- An existing invalid key prevents startup rather than being silently
  replaced, even if search is not selected. Provision writable per-instance
  private key storage in each deployment and test packaged startup on every
  supported platform; the local test does not establish platform coverage.
- Signed policy bundle verification reads **public** keys from
  `ANTIFOX_POLICY_PUBLIC_KEYS` (one or more PEM blocks) or the legacy
  `ANTIFOX_POLICY_PUBLIC_KEY`. During a rotation both the outgoing and incoming
  keys are trusted; remove the old key only after confirming the listed
  fingerprints. Without a key the submission endpoint fails closed with 503.
  The matching private keys must stay outside AntiFox. A recorded bundle is
  review metadata only; deploying a policy still requires a separate reviewed
  release path that is not implemented here.
- Feed scheduling is opt-in: set `ANTIFOX_FEED_SCHEDULER_INTERVAL` (for example
  `5m`; minimum `30s`) to start the bounded puller, and enable individual
  sources in the UI. Without it, use the manual due pass. Pulled indicators stay
  quarantined and never activate a detection.
