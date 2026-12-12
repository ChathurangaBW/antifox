# Release readiness

Status of the local deployment and the worker tooling. Updated as work lands.
Nothing here is pushed or published without an explicit instruction.

## Running services

| Component | Where | Version | Status |
|---|---|---|---|
| Portal | `127.0.0.1:8787` (bwrap sandbox) | v2.1.35-dev (local RC) | healthy |
| Portal database | PostgreSQL 18.7, socket `:15434`, db `postgres` | — | active |
| Worker instance | `127.0.0.1:8788` (podman, digest-pinned) | v2.1.35-dev (local RC) | healthy, `restart: unless-stopped` |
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
tool is in `tools.map`. Seven skills exist on disk without a visibility row
(`incident-response`, `nuclei-evidence-review`, `playwright-cli`,
`project-discovery`, `report-generation`, `scopesentry`,
`security-awareness-training`); they are deliberate exclusions documented and
enforced in `db/skill_visibility_test.go`, not gaps.

Per-profile versions are locked in `deploy/worker/locks/<profile>.lock`
(apt, pipx, pdtm hashes, git commits, bundle hashes, templates commit).
`lock-versions.sh --all --check` verifies an image still matches its lock.

## Local release candidate

- Built from `main` with `-tags embedui -trimpath -ldflags "-s -w -X main.version=v2.1.35-dev"`.
- Deployed to both the portal and the worker; both report `v2.1.35-dev` from `/api/health`.
- Rollback binary: `~/.antifox-release-backups/bin-v2134/antifox` (v2.1.34).
- Local gates passed on 2026-12-12: `go vet ./...`, docs link check,
  `go test ./...` on PostgreSQL, and the race detector.
- Not tagged, not pushed, not qualified by the release workflow.

## Fixed during readiness

- Refused installs are audited (`result=refused`), tested against PostgreSQL.
- Skill-to-tool links are explicit, removing the `file-upload-testing` → `file`
  false positive.
- Acceptance probes no longer consume the profile list via stdin (`dalfox`).
- Egress is restored automatically after a container restart.

## Open items

| Item | Owner | Note |
|---|---|---|
| Push commits / publish release | user | local commits ahead of `origin/main`; no push without instruction |
| Private registry | user decision | images are local-only; publish by digest |
| Publish the local RC | user | v2.1.35-dev runs locally; tag, push, and release workflow not run |
| Portal-to-worker task handoff | not demonstrated | two independent instances were verified, not integration |
| Reproducible rebuilds | locked | base images digest-pinned; tool versions recorded in `locks/*.lock` and checkable |
| Seven unregistered skills | documented | deliberate exclusions enforced by `TestShippedSkillsHaveDeliberateVisibility` |
