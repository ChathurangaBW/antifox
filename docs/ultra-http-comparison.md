# Baseline HTTP comparison — 2026-12-17

Baseline: `dc8acd3`. Current implementation: `356d218`, plus the identical
`server/http_baseline_comparison_test.go` fixture copied to both trees.
Each run used its own newly created PostgreSQL database with vector enabled;
both databases were dropped after testing.

Command (in each tree):

```sh
go test -race ./server -run '^TestHTTPBaselineSettingsAndSearch$' -count=1 -v
```

Results:

| Assertion | Baseline | Current |
| --- | --- | --- |
| Anonymous GET settings, intercept rules, pending, tool-config | 401 | 401 |
| Administrator GET the same four routes | 200 | 200 |
| Disable search through PUT settings and read back false | PASS | PASS |
| Explicit local SearxNG probe while automatic search is disabled | 200; ok=true; count=1 | 200; ok=true; count=1 |
| Race-enabled test result | `ok antifox/server 1.427s` | `ok antifox/server 1.424s` |

Local raw evidence:
`/tmp/opencode/http-local-comparison.yzqska` (baseline) and
`/tmp/opencode/http-local-comparison.70hlZz` (current).

## Discovered differences and test correction

An earlier fixture incorrectly assumed a disabled automatic search setting
also disabled the explicit provider-test endpoint. Both versions returned 200
and contacted the default provider. The corrected fixture explicitly selects a
local provider and checks its response, avoiding provider/network variability.
No production change was warranted by that failure.

Running the current `TestInterceptPolicyAndDecisionAuthorization` unchanged
against baseline failed eight authorization assertions with RBAC enforcement
disabled; the current version passed. Baseline allowed decision-only, unreviewed,
and viewer roles to edit policy, and unreviewed/viewer roles to decide pending
requests. Current mandatory scoped authorization is intentional hardening,
not identical baseline behavior. Initial raw evidence:
`/tmp/opencode/http-comparison.RuphVU` and
`/tmp/opencode/http-comparison.UdSlF0`.

## Scope

These are real-handler tests with database persistence, not a comparison of
route registrations. They establish the listed assertions only, not complete
response-schema equality, every mutation, all roles, browser flows, six-node
deployment compatibility, or all 30 integration capabilities. Full release
qualification remains open.

## Current-tree verification

`bash scripts/verify.sh`: `verify: OK` (vet, tests, doc links, signed
artifact/release fixtures, locale parity, web typecheck).

```text
$ go test -race ./db ./server ./engine/tool ./engine/mcp ./knowledge ./report ./selfupdate ./security/... -count=1 -timeout 5m
ok antifox/db                 3.450s
ok antifox/server             7.516s
ok antifox/engine/tool        1.021s
ok antifox/engine/mcp         1.005s
ok antifox/knowledge          1.012s
ok antifox/report             1.022s
ok antifox/selfupdate         1.070s
ok antifox/security/processenv 1.006s
ok antifox/security/secretbox 1.008s
```

The first full verification attempt failed the opt-out fixture's explicit
database-name guard because the harness used a unique name. Rerunning with a
newly created `antifox_optout_fixture` passed; no application change was needed.
All three verification databases were dropped afterward.

## Expanded mutation and scoped-RBAC comparison

The shared fixture now also verifies:

- JSON arrays for rule/pending lists; rule ID, enabled flag and action types;
  update identity; pending ID/status; mutation acknowledgement fields.
- Disabled deny-rule creation, update and deletion, each read back over HTTP.
- Invalid pending decision rejection (400), valid denial (200), and persisted
  state read back over HTTP.
- Tool-config change/readback and restoration.
- Search opt-out stored in the database, in addition to the settings response.
- Explicitly enforced RBAC for empty, read-only and decision-only custom roles;
  denied decisions leave pending state unchanged.

The exact same test file ran against both trees on separate fresh databases.
Set `ANTIFOX_HTTP_BASELINE=dc8acd3` **only in the baseline tree** to select the
documented policy-write expectation; leave it unset for current-tree gates.
No other assertion changes between runs.

| Custom role permissions | Rules read | Policy write baseline/current | Pending decision | Settings write |
| --- | --- | --- | --- | --- |
| None | 403 | 403 / 403 | 403 | 403 |
| `intercept:read` | 200 | 403 / 403 | 403 | 403 |
| `intercept:write` | 403 | 200 / 403 | 200 | 403 |

The policy-write difference is intentional least-privilege hardening.
No unintended regression was observed in these assertions. This is still
selected-contract coverage, not full response-schema or 30-capability parity.

```text
go test -race ./server -run '^TestHTTPBaselineSettingsAndSearch$' -count=1 -v
baseline: PASS; ok antifox/server 1.451s
current:  PASS; ok antifox/server 1.457s
```

Raw local evidence: `/tmp/opencode/http-expanded-final.zUr4xI` (baseline),
`/tmp/opencode/http-expanded-final.r5cguX` (current).

Final current-tree `bash scripts/verify.sh`: **`verify: OK`**.
Final full affected race suites, on disposable databases:

```text
go test -race ./db ./server ./engine/tool ./engine/mcp ./knowledge ./report ./selfupdate ./security/... -count=1 -timeout 5m
ok antifox/db                  3.479s
ok antifox/server              7.806s
ok antifox/engine/tool         1.019s
ok antifox/engine/mcp          1.008s
ok antifox/knowledge           1.010s
ok antifox/report              1.019s
ok antifox/selfupdate          1.061s
ok antifox/security/processenv 1.006s
ok antifox/security/secretbox  1.005s
```

All comparison and verification databases were dropped after their runs.

## Expanded core read contracts

The same fixture now also asserts matching runtime behavior for
`/api/rbac/me` (user, roles, permissions, scope), `/api/rbac/users`,
`/api/rbac/roles`, `/api/rbac/metadata`, `/api/agents`, `/api/tools`,
`/api/tools/usage`, `/api/llm`, `/api/llm/profiles`, `/api/llm/pool`,
`/api/llm/roles`, `/api/intercept/history`, `/api/skills`, `/api/mcp`,
`/api/stats`, `/api/tasks`, `/api/companies`, `/api/report-settings`,
`/api/conversations`, `/api/auth/status`, the baseline settings keys,
bad login (401), invalid workers (400), invalid settings JSON (400),
missing pending (404), invalid rule body (400), unknown route (404) and rule
toggle. Both trees passed the identical file:

```text
baseline dc8acd3: PASS; ok antifox/server 1.649s
current:          PASS; ok antifox/server 1.477s
```

Raw local evidence: `/tmp/opencode/http-contracts.kpodc7` (baseline),
`/tmp/opencode/http-contracts.8lrsZ9` (current). This is broader contract
coverage, still not full runtime parity across every route, role and mutation.

## Role and mutation sweep: 334-contract signed diff

The shared fixture sweeps 50 baseline GET routes plus parameterized lookups of absent and fixture entities (agents, skills, conversations, reports, exploration sequence) as anonymous, admin, viewer and operator. It also exercises isolated mutation fixtures for RBAC user/role lifecycle, an LLM profile plus pool settings, a real login and password change, company/asset/conversation lifecycle, intercept rule CRUD/toggle/decision, and settings validation. Excluded are SSE streams, traffic routes with no recorder, update checks and routes that would start an agent run. RBAC hex ids and numeric ids are normalized to `{id}`. Both trees passed, and the signed diff over the resulting snapshots reports:

```text
baseline=334 current=334 changes=11 regressions=0
Verified OK
schema GET /api/audit/logs|admin       200 -> 200
schema GET /api/audit/logs|operator    200 -> 200
schema GET /api/audit/logs|viewer      200 -> 200
schema GET /api/rbac/metadata          200 -> 200
schema GET /api/rbac/metadata|admin    200 -> 200
schema GET /api/rbac/metadata|operator 200 -> 200
schema GET /api/rbac/metadata|viewer   200 -> 200
schema GET /api/settings              200 -> 200
schema GET /api/settings|admin        200 -> 200
schema GET /api/settings|operator     200 -> 200
schema GET /api/settings|viewer       200 -> 200
```

All eleven changes are additive object fields; no status changed for any
route, role or mutation. Raw local evidence:
`/tmp/opencode/http-full-dc8acd3.json`,
`/tmp/opencode/http-full-feature-ultra-integration.json` and the signed
`report-full.json`. This still covers selected routes and does not establish
full runtime parity.

## All-platform isolation status

- **Linux with bubblewrap:** implemented and exercised by `-race` canaries
  (Bash workspace preservation, stdio MCP handshake, fail-closed refusals).
- **Linux without a usable bubblewrap:** `NewFilesystemIsolation` uses an
  unprivileged Landlock ruleset instead (system runtime read/execute,
  workspace read/write only). When Landlock is also unavailable,
  child-dependent tools (Bash, PTY, MCP stdio, Python, npm/rg installers)
  refuse to launch. There is no unisolated fallback.
- **macOS and Windows:** `NewProcessIsolation` returns "worker process
  isolation is only supported on Linux". The same child paths fail closed.
  No sandbox implementation or platform canary exists for these systems.
- Consequences: isolation parity across platforms is **unproven**, and
  functionality on non-Linux hosts is intentionally unavailable rather than
  unsandboxed.

## Signed version-diff gate

Running the shared fixture with `ANTIFOX_HTTP_SNAPSHOT=<file>` (and optional
`ANTIFOX_HTTP_SNAPSHOT_VERSION`) writes a normalized contract snapshot:
numeric path ids become `{id}`, query strings are dropped, each response gets a
deterministic one-level JSON shape, and repeated routes keep their last
observation. The same file runs on both trees.

`cmd/versiondiff` strictly parses both snapshots (bounded, unique routes,
unknown/duplicate keys rejected), can verify detached ECDSA signatures over the
inputs, compares them, signs the report, and exits nonzero on regressions
(removed contract or changed status). `-strict` also fails on schema changes.

Fixture run with a throwaway P-256 key:

```text
openssl dgst -sha256 -sign key.pem -out baseline.sig baseline.json
openssl dgst -sha256 -sign key.pem -out current.sig  current.json
go run ./cmd/versiondiff -baseline baseline.json -baseline-sig baseline.sig \
  -current current.json -current-sig current.sig -verify-key pub.pem \
  -report report.json -sign-key key.pem
baseline=35 current=35 changes=2 regressions=0
openssl dgst -sha256 -verify pub.pem -signature report.json.sig report.json
Verified OK
schema GET /api/rbac/metadata 200 -> 200
schema GET /api/settings 200 -> 200
```

Both schema changes are additive (new settings fields and new RBAC permission
metadata); there was no removed contract or status regression. This covers the
selected contracts emitted by the comparison fixture, not the entire API.

## Final local runtime parity run

Repeated on 2026-12-17 with the branch code and ledger reconciliation at
`3f099be` (subsequent documentation-only evidence update does not alter
runtime code), using separate newly created disposable PostgreSQL databases
for the baseline worktree and current tree. Baseline selection remained
confined to `ANTIFOX_HTTP_BASELINE=dc8acd3` in the baseline tree; both
databases were dropped afterward.

```text
baseline run: antiFox/server TestHTTPBaselineSettingsAndSearch PASS (race)
current run:  antiFox/server TestHTTPBaselineSettingsAndSearch PASS (race)
versiondiff: baseline=334 current=334 changes=11 regressions=0
             Verified OK (detached report signature verified with openssl)
```

The 11 normalized schema changes are additive fields on the three reported
contracts (`GET /api/audit/logs` for admin/operator/viewer,
`GET /api/rbac/metadata` for anonymous/admin/operator/viewer, and
`GET /api/settings` for anonymous/admin/operator/viewer). No status changed
and no contract was removed; the signed report classified every change as
`schema`. Latest evidence directory: `/tmp/opencode/http-final2.B9nZA4`
(`baseline.json`, `current.json`, `report.json` and detached signatures;
earlier identical run: `/tmp/opencode/http-final.ur7xSY`).

Final local gates on `3f099be`: `scripts/verify.sh` with disposable
PostgreSQL and browser E2E returned **`verify: OK`** / **`browser E2E: PASS`**;
`go test -race -p 1 -count=1 -timeout 10m ./...` on a disposable database
returned exit 0 with every tested package passing. These remain local
selected-contract and disposable-database results; live six-instance
deployment qualification is listed in `docs/ultra-integration.md` under
Deployment-Time Notes.
