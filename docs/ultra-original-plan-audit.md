# Original-plan traceability audit (2026-12-18)

## Sources and interpretation

- Original: [ARTEX-Ultra README at `e71b3b3cc66435c99a406b46b704ac3c57145401`](https://github.com/markmini1234/ARTEX-Ultra/blob/e71b3b3cc66435c99a406b46b704ac3c57145401/README.md#what-ultra-adds), “What Ultra adds,” 30 entries. The fetched README SHA-256 is `21d107c08c73da31d2e5d78e8f31c06f58f59cf4aa5bbc5cac2943c865cb825e`.
- Local implementation: [the AntiFox defensive integration ledger](ultra-integration.md), its code, tests, browser E2E and live checks. “Complete locally” in that ledger means complete **for its explicitly narrowed scope**; it does not mean exact original-plan parity.
- The table compares *requirements*, not just feature names. “Gap” means a directly evidenced semantic difference. “Unverified” means the plan's stronger end-to-end claim has not been established by the cited tests. No untrusted upstream code was executed and no target-facing tests were run.

| # | Original-plan acceptance point | Local evidence | Traceability finding |
|---|---|---|---|
| 1 | Feed rules have immutable versions and reviewed activation | `docs/ultra-integration.md` #1, #6: review-only quarantine, no automatic detection activation | **Gap:** rule lifecycle is not equivalent. |
| 2 | Feed pulls have **per-source** intervals | `db/security_sources.go`, `server/security_feed_scheduler.go`, settings UI and isolated-DB/browser tests: audited, bounded per-source cadence with existing five-minute default and failure backoff | **Partial gap closed:** per-source due decisions are tested. The global scheduler remains opt-in, and its tick determines when due sources are observed; fleet scheduling parity is not proven. |
| 3 | MISP/TAXII intake and discovery including skipped-object accounting | Ledger #3; TAXII/MISP cursor tests and authenticated UI | **Unverified:** full original import semantics and per-object skip accounting. |
| 4 | High-priority imported tags directly change runtime verdict | Ledger #4 explicitly confines tags to operator verdict conflicts | **Gap:** no automatic runtime verdict escalation. |
| 5 | Search/feed credentials sealed at rest, wrong-key failure | Ledger #5, `security/secretbox/`, browser recovery tests | **Locally tested:** production fleet key distribution/rotation remains operator work. |
| 6 | Per-rule Sigma/YARA/Suricata registry and versioning | Ledger #6 explicitly keeps parsed metadata in quarantine; no rule evaluation | **Gap:** registry/version lifecycle is narrower. |
| 7 | Object-by-object STIX validation retains bad objects with reasons | Ledger #7 covers selected indicators and patterns | **Unverified:** unsupported object and partial-failure parity. |
| 8 | Cross-import normalized-hash deduplication | Ledger #8 explicitly deduplicates **per source** | **Gap:** deduplication scope differs. |
| 9 | Risk combines active rules/IOCs, scope drift and command signals | Ledger #9: advisory score over command/taint/first-contact signals | **Gap:** active intelligence/rules are not in that runtime decision. |
| 10 | Guard escalates broader code-capable artifact behavior | Ledger #10 describes a command-text heuristic; guard tests | **Unverified:** exact original categories and file provenance. |
| 11 | Optional Linux minimal-root, networkless task namespace | Ledger #11: 0700 task workspace and child isolation | **Gap:** different sandbox/network semantics; no target-facing qualification. |
| 12 | Remove secret-bearing process environment at startup | Ledger #12: child-launch filtering and Linux filesystem boundary | **Different control:** strong child isolation is tested, but not identical to an application-wide vault guarantee. |
| 13 | First contact and broken assessment fail closed | Ledger #13: optional read-only control, per-guard in-memory approval | **Unverified:** all assessment-failure paths and persisted task state. |
| 14 | Nine asset-specific, evidence-driven domains inform the planner | `db/asset_coverage.go:9-12`; ledger #14: **seven manual** review domains | **Gap:** domain taxonomy, evidence anchoring and planner integration differ. |
| 15 | Expiring allow-rule **and asset** exceptions | Ledger #15: expiring intercept rules only | **Gap:** asset exceptions are not implemented. |
| 16 | One stop freezes tools, pauses tasks and revokes sessions | `db/security_runtime.go`, `guard/guard.go`, `server/security_runtime.go`: durable stop switch, fail-closed guard checks, atomic task pause/session revocation/feed disable and cancellation of in-flight task execution; isolated-DB and browser recovery tests | **Partial gap closed:** single-instance defensive stop and audited recovery are tested on disposable databases. Fleet-wide propagation and independent child-process termination are not proven; do not trigger a live emergency stop as a test. |
| 17 | Egress applies to proxy, search and direct child traffic | Ledger #17: proxy policy; worker nftables is separately deployed | **Unverified:** uniform application-level refusal/audit across search and direct paths. |
| 18 | Host-escape signals quarantine a task | Ledger #18: pre-tool block and audit | **Gap:** task quarantine semantics differ. |
| 19 | Seven roles and conditional two-person approval | Ledger #19; RBAC and two-session browser tests | **Locally tested:** conditional single-admin mode and fleet deployment parity require separate evidence. |
| 20 | Every risk verdict and security mutation gets verified actor/time | Ledger #20: transactional security mutation audit | **Unverified:** continuous verdict coverage for every runtime call. |
| 21 | Task/tool/model events form one verifiable trace-linked hash chain | Ledger #21: explicit segments of security audit rows | **Gap:** not a continuous task/tool/model-call timeline. |
| 22 | Inspect untrusted content for instruction/credential lures and taint task | Ledger #22: taint from tool sources, per-guard memory | **Unverified:** complete content-class coverage and restart persistence. |
| 23 | Honeypot evidence persists on assets and gates later calls | `db/security_asset_honeypot.go`, `server/security_asset_honeypot.go`, `server/security_honeypot.go`: operator-supplied evidence is linked to an existing asset, sealed, digest/score-checked on read and audited alongside a one-time reviewer verdict and reason. The stateless preview remains available. Disposable-DB and browser tests exercise persistence and review; deletion preserves a historical reference. | **Partial gap closed:** no runtime guard consumes the score or verdict or gates later calls. No target is contacted. Keyed restore, fleet behavior and original-plan parity are unverified. |
| 24 | Broad local-router catalog plus bounded loopback discovery | Ledger #24: four form-fill presets without discovery | **Gap:** catalog and discovery differ. |
| 25 | 19 versioned scenarios verify action **and** minimum risk | `security/safetylab/lab.go`, API and browser tests: 19 harmless, versioned hook-only cases with real action and advisory risk-floor assertions | **Partial gap closed:** count and local action/risk checks now match, but equivalence to the original scenario catalog and any target-facing outcomes is unverified. |
| 26 | Approved validation computes detection, false-positive and latency rates | Ledger #26: harmless in-process control checks/results | **Gap:** no original-style detection metrics on observed results. |
| 27 | Connector imports persist evidence and record stop conditions/reasons | `security/connectors/`, `db/security_offline_evidence.go`, `db/security_handoffs.go`: preview remains stateless; authorized uploads are sealed under an approved open handoff, digest-checked on read, and audited. Approved plan stores stop conditions; handoff closure/cancellation stores reason. Disposable-DB and browser tests cover persistence, RBAC, wrong key and integrity failure. | **Partial gap closed:** offline evidence and operator reason are durable, but no running-test stop or automatic stop-condition evaluation exists. Keyed evidence restore and fleet behavior remain unverified. |
| 28 | Signed release package with verified rollback | Ledger #28: review workflow and advisory gate; release activation is separate | **Gap:** not the same signed evolution/release lifecycle. |
| 29 | Gate requires entire lab and same-case validation rerun | Ledger #29: signed diff over 334 selected HTTP contracts | **Gap:** selected-contract comparison does not prove the original gate. |
| 30 | Signed package writes verified rule bodies and supports staged key rotation | Ledger #30: restrict-only signed policy bundle and trust manifests | **Unverified:** original package-file deployment and key-promotion semantics. |

## Evidence-backed conclusion and next gates

The existing `verify.sh`, browser E2E, race-test outcomes and six healthy
local nodes establish a **defensive AntiFox implementation tested locally**,
not deployment of the latest changes or 100% original-plan end-to-end parity.
In particular, rows **4, 14 and 21** retain direct code/ledger evidence of
missing original behavior; #2, #16, #23, #25 and #27 remain partial or unverified against
the upstream semantics.
The most recent cross-package aggregate statement coverage is 50.0%; it is not a
substitute for path-by-path proof. The deployed binary also reports `dev`, not
a published signed release; see [deployment QA](post-deployment-qa.md).

Next safe qualification work should prioritize fleet stop propagation,
durable review evidence and operator RBAC/recovery tests on
disposable databases. Planner-directed target execution and other
target-facing capabilities in the original plan are **not** authorized by this
defensive integration audit. No `PRODUCTION GO` claim of *exact upstream
parity* is supported by the current evidence.
