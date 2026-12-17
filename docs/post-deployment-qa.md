# Post-deployment QA work record

This is an incomplete audit record, **not a production sign-off**.

## Verified evidence (2026-12-17)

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

These source fixes are not yet deployed. No endpoints, permissions, search
providers, or isolation checks were removed or disabled.

## Open findings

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

## Safety constraints

Keep live databases and accounts intact. Use disposable databases for destructive
tests, emergency stop, schema failure injection and fixture account creation.
Do not broaden live container privileges or remove isolation to obtain a pass.
Preserve existing search configuration and distinguish health, fixture tests,
live search connectivity and authenticated end-to-end readiness.
