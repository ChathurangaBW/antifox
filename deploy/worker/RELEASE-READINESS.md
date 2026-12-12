# Release readiness

Status of the local deployment and the worker tooling. Updated as work lands.
Nothing here is pushed or published without an explicit instruction.

## Running services

| Component | Where | Version | Status |
|---|---|---|---|
| Portal | `127.0.0.1:8787` (bwrap sandbox) | v2.1.34 | healthy |
| Portal database | PostgreSQL 18.7, socket `:15434`, db `postgres` | — | active |
| Worker instance | `127.0.0.1:8788` (podman, digest-pinned) | v2.1.34 | healthy, `restart: unless-stopped` |
| Worker database | same cluster, db `antifox_worker_test` | — | active |
| Worker egress | `antifox-worker-egress.timer` | — | active, re-applies after restart |

`tool_runtime_installs` is `false` in both databases.

## Worker images

Five profiles, all acceptance-passed twice (build and runtime user), all local.

| Profile | Tools | Purpose |
|---|---:|---|
| `reporting` | 0 | evidence review, report writing |
| `recon` | 7 | asset and service discovery |
| `windows` | 5 | AD/Windows assessment |
| `web` | 18 | web application assessment |
| `re` | 11 | reverse engineering and exploit development |

Digests: `deploy/worker/dist/worker-images.txt` (generated, not committed).

## Tool mapping

| Inventory | Count | Source |
|---|---:|---|
| Kali packages available | 72,601 | Kali repository |
| `tools.map` rows | 37 | `deploy/worker/tools.map` |
| Runtime registry | 22 | DB `tools` table |
| Profile union | 37 | `deploy/worker/profiles/*.txt` |
| Skills on disk | 35 | GitHub repo at pinned commit |
| Skills registered in DB | 28 | `agent_skill_visibility` |
| Explicit skill-to-tool links | 7 | `deploy/worker/skill-tool.map` |

`inventory-report.py` passes: every registry tool is in a profile, every profile
tool is in `tools.map`. Seven skills exist on disk but have no visibility row,
so no agent sees them; they are intentionally not auto-registered.

## Fixed during readiness

- Refused installs are audited (`result=refused`), tested against PostgreSQL.
- Skill-to-tool links are explicit, removing the `file-upload-testing` → `file`
  false positive.
- Acceptance probes no longer consume the profile list via stdin (`dalfox`).
- Egress is restored automatically after a container restart.

## Open items

| Item | Owner | Note |
|---|---|---|
| Push commits / publish release | user | 9 local commits ahead of `origin/main`; no push without instruction |
| Private registry | user decision | images are local-only; publish by digest |
| Deploy the audit/mapping fixes | next release | running binary is v2.1.34, which predates them |
| Portal-to-worker task handoff | not demonstrated | two independent instances were verified, not integration |
| Reproducible rebuilds | open | base images are digest-pinned; tool versions are not |
| Seven unregistered skills | decision needed | register or document as deliberately excluded |
