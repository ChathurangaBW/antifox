# Ultra integration manifest (local implementation record)

Reference: ARTEX-Ultra `e71b3b3cc66435c99a406b46b704ac3c57145401`.
Baseline: AntiFox `dc8acd3`. The full 30-entry ledger and deployment notes are
in [`ultra-integration.md`](ultra-integration.md).

The pinned reference Git tree was reviewed alongside the ledger. These 17
entries were the original engineering prioritization, not a waiver of the
other 13 entries. On `feature/ultra-integration`, all 17 and the remaining
13 are implemented locally with positive/negative backend tests, real-handler
or UI coverage where applicable, and disposable-PostgreSQL verification.
Local completion is not a claim that six-instance staging, portal deployment,
non-Linux process isolation or target-facing validation has already run; those
remain in the ledger's **Deployment-Time Notes**.

| Ledger # | Target capability | Reference implementation reviewed | AntiFox local implementation and evidence |
|---|---|---|---|
| 1 | Governed threat-intelligence hub | `db/security_intel.go`, `server/security_intel.go` | Intelligence schema/store/API, active manual and scheduled pulls, quarantine indicators, verdict/rollback, policy bundles and review UI; handler and browser E2E pass. |
| 2 | Scheduled feed pulls and cursors | `security/intel/fetch.go`, `db/security_intel.go` | Opt-in ticker (`ANTIFOX_FEED_SCHEDULER_INTERVAL`), manual due pass, per-source cursor/status/backoff and audited enable; `TestScheduledFeedPullsAndCursor` passes. |
| 3 | MISP intake and TAXII discovery | `security/intel/misp.go`, `server/security_intel.go` | TAXII 2.1 discovery, paginated object pull, collection selection and `added_after`; MISP attribute parsing and timestamp sync; `TestTAXII...`/`TestMISPSyncCursorAndPull` pass. MISP uses bearer-token credentials. |
| 4 | Indicator tags affect verdicts | `guard/risk_intel_test.go`, `db/security_intel.go` | Normalized, audited indicator tags gate conflicting verdicts unless explicitly overridden; `TestIndicatorTagsAffectVerdicts` and browser E2E cover it. |
| 5 | Encrypted feed/search credentials | `security/secretbox/`, `security/intel/` | Search and feed tokens are AES-256-GCM sealed with per-instance key; active pulls decrypt in memory; wrong-key failure/recovery and browser E2E pass. |
| 8 | IOC normalization | `db/security_intel.go`, `security/intel/` | Defang, normalize, deduplicate per source and bounded quarantine; `security/intel` package tests pass. |
| 9 | Runtime risk guard | `guard/guard.go`, `guard/risk.go` | Bounded 0-100 scoring, configurable threshold, settings UI and safety-lab coverage; `guard` tests pass. |
| 10 | Target-artifact execution approval | `security/policy/assess.go`, `guard/` | Workspace artifact detection requires operator approval; unattended agents are blocked; guard/handler tests pass. |
| 11 | Optional task namespace sandbox | `security/sandbox/` | Optional per-task 0700 workspace boundary and path rejection; worker isolation tests pass. |
| 12 | Credential isolation | `security/policy/env.go`, `security/sandbox/` | Every same-UID child path requires `PrepareProcess` or fails closed; installer/update/probe/docx/grep/python boundaries and race canaries pass on Linux/bubblewrap. Non-Linux fails closed. |
| 16 | Emergency stop/session revocation | `guard/emergency_test.go`, `server/security_runtime.go` | Admin-only, reasoned, transactional session-token revocation plus feed disable, UI and browser E2E; fleet propagation is a deployment-time step. |
| 19 | Seven roles and two-person approval | `db/security_evolution.go`, `server/security_evolution.go` | Seven system roles, mandatory scoped RBAC, immutable revisions, two separate approvers in browser E2E, measured validation execution and evidence close. No target execution. |
| 20 | Auditable security decisions | `security/audit/`, `server/security_audit.go` | Transactional actor-attributed audit on mutations and security settings, rollback-on-audit-failure, redacted query/export API/UI, audit log rendering and browser E2E. |
| 21 | Hash-chained behaviour timeline | `security/audit/hash.go`, `security/audit/recorder.go` | Sealed redacted segments chain audit digests, tamper/delete detection, UI seal/status and browser E2E. Sealing is explicit, not automatic. |
| 26 | Approved detection validation | `db/security_validation.go`, `server/security_validation.go` | Approved in-window plan execution runs harmless in-process control checks and persists measured results with transaction audit; handler and browser E2E pass. |
| 28 | Security evolution workflow | `db/security_evolution.go`, `server/security_evolution.go` | Protected proposal/plan revisions, release request, advisory gate evaluation and signed-bundle status; explicit restrict-only activation is separate. |
| 30 | Signed policy bundle and key rotation | `security/release/` | ECDSA/Ed25519 verification, trusted-key rotation set, exact-byte retention, pinned trust manifests, restrict-only activation/revocation and fail-closed unreadable state; tests and browser E2E pass. Node public keys are provisioned in deployment config. |

The remaining ledger entries (6, 7, 13–15, 17–18, 22–25, 27, 29) are locally
implemented and tested in the same ledger; see
[`ultra-integration.md`](ultra-integration.md) for their scope boundaries and
the local verification commands/results. Six-instance deployment, staging,
non-Linux isolation and any target-facing qualification remain rollout
prerequisites, not missing local code.
