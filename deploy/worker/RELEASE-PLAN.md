# Release remediation plan

Last updated 2026-12-12. Companion to `RELEASE-READINESS.md`. Each item states
the fix, how it is verified, and who can unblock it.

## Phase 1 - verified locally

| Item | Fix | Verification | State |
|---|---|---|---|
| Continuous isolation | Startup observations | One sample per start across three starts | partial; continuous enforcement unproven |
| Log coverage | Reconcile captured counts and disclose gaps | 268/268 saved messages matched in order; 18 banner lines confirmed, 60 inferred continuations; session end missing | partial |
| Audit pagination | Bound each review to its initial newest ID until refresh | Isolated: 101 original entries on three pages with four concurrent appends. Live: temporary Administrator, 105+4 fixtures, First/Prev/Next/Last and refresh passed with the `through` boundary sent; fixtures and account removed | verified locally and live |
| Portal shell/tool availability | Read-only `/usr` plus `/tools-bin` in the sandbox, tools copied from local images | Binaries present in the live process; Bash calls succeeding | done, partial tool set |
| Audit refusal display | Refused results get their own badge, filter and error banner | TypeScript build; 15 badge cases in 3 locales | done |

## Phase 2 - local work still possible

| Item | Fix | Verification | Blocker |
|---|---|---|---|
| Worker crash recovery | A systemd user unit that starts the container and restarts it on exit, instead of relying on the rootless restart policy | Kill the container, observe systemd restart it, rules re-applied by the entrypoint | done: `antifox-worker-web.service`, two kills recovered in ~5 s |
| Reproducible builds | Consume the committed locks and bundle manifest during install; compare the rebuilt image against the lock | Rebuild one profile from the recorded base digest and `lock-versions.sh <profile> --check` | done for recon: rebuild matched 7/7 tools |
| Remaining sandbox tools | Bundle script-based tools (sqlmap, nikto, whatweb, ...) with their support files in the image | Each tool runs a harmless `--help` inside the sandbox | done for sqlmap, nikto, wafw00f, arjun, jwt_tool, whatweb (Ruby 3.3 bundled) |

## Phase 3 - blocked on a decision or access

| Item | What is needed | Owner |
|---|---|---|
| Portal-to-worker integration | Architecture decision: there is no handoff API, and multi-instance coordination is absent (process-local engine state, no cross-instance lock). Verified state and options are in `deploy/worker/INTEGRATION-DECISION.md`; option A (portal calls the worker's task API) is recommended. | user |
| Operator acceptance | Temporary local Administrator verified login, the RBAC API and audit pagination live on 2026-12-12 17:53, then was removed. An authorized operator still signs off the dashboard with an existing account. | user |
| Hosted qualification | Push/tag authorization so the release workflow runs on the candidate; the local full suite and race detector are already green. | user |
| Private registry | Choice of registry before any image publication | user |

## Exit criteria for a GO

1. Phase 2 items verified.
2. Integration demonstrated end to end: a task created on the portal executes
   on the worker and its result is delivered back, with both databases
   showing consistent evidence.
3. Hosted qualification green on the exact published artifacts.
4. Live-account acceptance signed off by the operator.
5. Readiness record updated with the evidence and the decision changed to GO.
