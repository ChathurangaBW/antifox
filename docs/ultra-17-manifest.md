# Working 17-item integration manifest (not a parity sign-off)

Reference: ARTEX-Ultra `e71b3b3cc66435c99a406b46b704ac3c57145401`.
Baseline: AntiFox `dc8acd3`; current work is tracked in
[`ultra-integration.md`](ultra-integration.md). The pinned reference Git tree
was inspected alongside the ledger; its README describes **30** capabilities,
not a separately designated set of 17. These 17 are an **engineering
prioritization**, not a claim that the reference prescribed this subset or that
the other 13 have been waived. The ledger's all-30 release gate remains in
effect.

Selection rule: retain the four started items, then select their direct
dependencies for credentialed intelligence intake, runtime isolation/control,
auditable approvals, validation and release. Avoid replacing AntiFox's existing
web search, intercept routes, account store or release-signing workflow.
Reference paths below identify source to **review and adapt**, not code to
bulk-merge.

| Ledger # | Target capability | Reference implementation to review | AntiFox evidence / remaining work |
|---|---|---|---|
| 1 | Governed threat-intelligence hub | `db/security_intel.go`, `server/security_intel.go` | No intelligence store/API |
| 2 | Scheduled feed pulls and cursors | `security/intel/fetch.go`, `db/security_intel.go` | No feed scheduler/cursors |
| 3 | MISP intake and TAXII discovery | `security/intel/misp.go`, `server/security_intel.go` | No intake/discovery endpoints |
| 4 | Indicator tags affect verdicts | `guard/risk_intel_test.go`, `db/security_intel.go` | No intelligence verdict wiring |
| 5 | Encrypted feed/search credentials | `security/secretbox/`, `security/intel/` | Search sealed; inactive feed recovery browser E2E passed; active feed integration missing |
| 8 | IOC normalization | `db/security_intel.go`, `security/intel/` | No normalized indicator store |
| 9 | Runtime risk guard | `guard/guard.go`, `guard/risk.go` | No runtime guard |
| 10 | Target-artifact execution approval | `security/policy/assess.go`, `guard/` | No artifact approval transition |
| 11 | Optional task namespace sandbox | `security/sandbox/` | No qualified task namespace sandbox |
| 12 | Credential isolation | `security/policy/env.go`, `security/sandbox/` | PrepareProcess fail-closed; installer helpers cannot Start; no Windows taskkill child; smoke uses bwrap; hosts without bwrap cannot run isolated tools |
| 16 | Emergency stop/session revocation | `guard/emergency_test.go`, `server/security_runtime.go` | No six-node stop/revocation |
| 19 | Seven roles and two-person approval | `db/security_evolution.go`, `server/security_evolution.go` | 2-approver API plus recorded validation execution (no tools); signed release still unimplemented |
| 20 | Auditable security decisions | `security/audit/`, `server/security_audit.go` | Query/export UI; atomic intel, intercept and RBAC mutation audits with rollback-on-audit-failure; no runtime-policy activation or browser E2E |
| 21 | Hash-chained behaviour timeline | `security/audit/hash.go`, `security/audit/recorder.go` | No append-only event timeline |
| 26 | Approved detection validation | `db/security_validation.go`, `server/security_validation.go` | In-window offline evidence handoff; no measured results or execution |
| 28 | Security evolution workflow | `db/security_evolution.go`, `server/security_evolution.go` | Inert approved proposal can request release gates; no signing/activation |
| 30 | Signed policy bundle and key rotation | `security/release/` | No separate policy trust/verification |

The remaining ledger items (6, 7, 13–15, 17–18, 22–25, 27, 29) are **not
deleted or accepted as complete**. Their absence blocks the original 30-item
release gate, and these 17 also remain incomplete. For every row require
positive/negative backend tests, real UI/service wiring where applicable,
preservation tests for the existing web service, disposable migration/recovery
tests and six-instance qualification before claiming parity.
