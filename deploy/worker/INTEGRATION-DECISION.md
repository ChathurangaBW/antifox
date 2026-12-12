# Portal-to-worker integration decision

Status: **awaiting user decision**. No integration code has been written.
This document records the verified state and the options; it does not select
an architecture.

## Verified state — 2026-12-12 18:12 UAE

| Fact | Evidence |
|---|---|
| Portal serves `v2.1.35-dev.761507b` | `/api/health` on `127.0.0.1:8787` |
| Worker serves `v2.1.35-dev.a441d74` | `/api/health` on `127.0.0.1:8788` |
| Portal task 1: `created`, paused, `completed_at` null | `tasks` table |
| Portal activity: 3,787 rows; findings: 0 | `activity`, `findings` tables |
| Worker database: 0 tasks, 0 activity | `antifox_worker_test` |
| Worker has 0 RBAC users and 0 LLM profiles | `rbac_users`, `llm_profiles` |
| Worker `GET /api/auth/status` | `{"initialized":false}` |
| Worker signed-out `GET /api/tasks` | HTTP 401 |
| Worker engine state | startup log: no LLM provider configured; engine idle |
| Portal code contains no worker registration or handoff client | search for worker URL/registration/handoff found only the unrelated secret handoff in `cmd/antifox` |
| Worker exposes the same task API as the portal | `server/server.go:623-627`; `POST /api/tasks` calls `createTask` |

The worker is a full AntiFox instance reachable on loopback, but it has never
been initialized: no administrator, no LLM profile, no task, no activity.
The portal has no code path that creates work on it or reads results back.

## Options

### A. Portal calls the worker's existing REST API (recommended)

The portal stores a worker base URL and a service token. On task submission it
creates the task through the worker's authenticated `POST /api/tasks`, keeps a
mapping between the portal task and the worker task, polls `GET /api/tasks/{id}`
and activity, and records the mirrored result in the portal audit trail.

- Uses the API already present on both instances; no shared database.
- New code is primarily a portal-side client, configuration, and a mapping
  record; worker code is unchanged.
- Requires the portal to reach the worker over the network and the worker to be
  initialized with an administrator and an LLM profile.
- Polling and retry semantics are simple and must be made idempotent.

### B. Worker pull/queue handoff

The portal exposes a job queue and the worker polls it, claims a job with a
lease, executes it, and pushes status/results back.

- Works when only the worker can initiate connections; better retry semantics.
- Requires new authenticated endpoints, a job schema, lease/idempotency rules,
  and changes on both instances. Larger change than A.

### C. Shared database coordination

Both instances share one task database and coordinate through leases or
advisory locks.

- Rejected by the earlier architecture preference and by current code facts:
  engine `Started`/`IsPaused` is process-local (`server/engine.go`) and planner,
  scheduler and trigger firing have no cross-instance lock. Two instances would
  duplicate scheduling rather than hand off work.

### D. Defer integration

Keep production readiness at NO-GO and document the gap. No code changes.

## Required inputs from the user

1. Choose A, B, C or D. Option A is recommended for the first demonstrable
   handoff because it preserves separate databases and uses the existing task API.
2. Authorize initializing the worker: create its administrator through the
   one-time setup token, configure an LLM profile, and keep
   `tool_runtime_install=false`.
3. Decide how the worker gets an LLM key: copy the existing portal profile into
   the worker database, or provide a separate key. No key is recorded in this
   document.
4. Provide an operator session for dashboard sign-off, or authorize a temporary
   local administrator account that is removed after the acceptance. The audit
   pagination acceptance already used the temporary-account path and removed it.

## Acceptance plan if option A is chosen

1. Initialize the worker; verify `/api/auth/status` reports initialized and
   `tool_runtime_install=false`.
2. Configure the portal with the worker URL and service token; keep the token
   out of logs and the repository.
3. Create a small task in the portal against an authorized local lab target.
4. Verify the worker database contains exactly one corresponding task, then
   observe status/activity transitions on the worker.
5. Verify the portal shows the mapped task status and mirrored activity, and
   that its audit trail records the handoff. Confirm no duplicate scheduling.
6. Record SQL rows from both databases, the worker and portal journal lines,
   and the browser result. Then complete operator dashboard sign-off.

Until steps 1–6 are done, end-to-end handoff remains undemonstrated and the
readiness decision stays NO-GO.
