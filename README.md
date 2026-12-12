<div align="center">

<img src="web/public/logo.png" alt="AntiFox Guardian shield logo" width="160" height="160" />

# AntiFox

**Evidence-focused AI security testing and reporting platform**

Plan work, preserve observations, review findings, and produce structured reports from one self-hosted application.

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/ChathurangaBW/antifox?display_name=tag&sort=semver)](https://github.com/ChathurangaBW/antifox/releases/latest)
[![Repository](https://img.shields.io/badge/GitHub-ChathurangaBW%2Fantifox-181717?logo=github)](https://github.com/ChathurangaBW/antifox)
[![Container](https://img.shields.io/badge/GHCR-chathurangabw%2Fantifox-2496ED?logo=docker&logoColor=white)](https://github.com/ChathurangaBW/antifox/pkgs/container/antifox)

<img src="screenshots/login-en.png" alt="AntiFox sign-in screen" width="860" />

</div>

## What it provides

AntiFox is a self-hosted Go and PostgreSQL application for organizing **authorized** security-assessment work. Its task engine keeps a shared asset inventory and a per-task exploration graph so work, observations, evidence, and findings remain connected.

- **Task orchestration** — a planner, parallel workers, and an interactive main agent coordinate task-scoped work over a shared exploration graph.
- **Kali-native tool layer** — worker images are built on Kali Linux and integrate apt packages, ProjectDiscovery (pdtm), pipx, git-script tools, bundled binaries, and template/wordlist packs. `deploy/worker/tools.map` describes 46 provisioning entries, `profiles/*.txt` select tools per node, and `skill-tool.map` records 7 explicit skill→tool associations. The server catalog registers every mapped executable and re-seeds by content fingerprint, so new entries appear on upgrade without a version bump.
- **Profile-aware inventory** — each node declares its profile and reports registered, in-profile, executable-found and unverified counts separately. The UI marks “Other profile”, “Executable not found on this instance” and “Not verified”; it never claims that a tool executed successfully. Usage shown on tool cards is inferred from Bash command text, not confirmed execution.
- **Hardened delivery** — worker containers run as non-root UID 10001 with a read-only root filesystem, dropped capabilities, a default-deny egress allowlist, pinned base images, SBOMs, build provenance, and release qualification across Linux, macOS, and Windows.
- **Asset and evidence management** — collect assets, inspect recorded traffic, and keep facts and findings linked to the work that produced them.
- **Finding workflow** — retain structured reproduction details, traffic references, severity, remediation notes, and verification status.
- **Reports** — produce DOCX reports with selectable findings and organization/report-template settings.
- **Operations controls** — RBAC, audit records, configurable intercept rules, and a first-run setup token.

> Use AntiFox only on systems you own or are explicitly authorized to assess. Review generated results and reports before relying on them.

## What is distinctive

- **Self-hosted and single-binary** — the Go server serves the embedded web UI; PostgreSQL is the only external service.
- **Evidence is a graph, not a chat log** — assets, goals, intents, facts, findings, traffic and reports stay linked to the task that produced them.
- **The tool layer is part of the deployment contract** — node images are profile-specific, pinned, egress-restricted and qualified; inventory distinguishes registration from executable lookup.
- **Operational transparency** — audit records, RBAC, setup tokens and release qualification reports are first-class, not add-ons.

These are properties of this codebase, not a claim that other tools lack them.

## Quick start with Docker

Docker Compose starts AntiFox and PostgreSQL with persistent local data.

```bash
git clone https://github.com/ChathurangaBW/antifox.git
cd antifox
cp .env.example .env
# Edit .env and set a strong POSTGRES_PASSWORD.
docker compose up -d
```

Open [http://localhost:8787](http://localhost:8787).

On the first start, open `/setup` and enter the setup token from the service log:

```bash
docker compose logs antifox | grep "Setup token"
```

The LLM settings may be supplied with environment variables in `.env` or configured in the application. See [`.env.example`](.env.example) for supported variables.

### Update a Docker deployment

Review the release notes and back up your database before upgrades. Then pull and recreate the services:

```bash
docker compose pull
docker compose up -d
```

The Compose file uses `pgvector/pgvector:pg16`. If upgrading an existing volume from the earlier Alpine PostgreSQL image, follow the migration note in [`docker-compose.yml`](docker-compose.yml), including the required index maintenance.

## Other installation options

### Prebuilt binaries

Download an archive for your platform from [GitHub Releases](https://github.com/ChathurangaBW/antifox/releases/latest). Copy `config.example.json` to `config.json`, configure PostgreSQL, then run `antifox` (or `antifox.exe` on Windows).

```bash
cp config.example.json config.json
./antifox
```

### Build from source

Requirements:

- Go **1.26+**
- Node.js **20+**
- PostgreSQL
- Python 3 with `python-docx` for DOCX rendering

```bash
cd web
npm ci
NEXT_EXPORT=1 npm run build
cd ..

mkdir -p server/webui/dist server/skillsdist
cp -r web/out/. server/webui/dist/
cp -r skills/. server/skillsdist/
rm -rf server/skillsdist/report-generation

CGO_ENABLED=0 go build -tags embedui -o antifox ./cmd/antifox
./antifox
```

### Worker profiles and tool inventory

Worker nodes are built per profile from `deploy/worker/profiles/<profile>.txt`, and the image contains that profile's tools. The repository defines five profiles: `web` (27 tools), `recon` (16), `re` (20), `windows` (14), and `reporting` (0). A node declares its profile with `ANTIFOX_NODE_PROFILE`; `ANTIFOX_PROFILE_DIR` overrides the profile directory (default `/opt/antifox-deploy/profiles`).

The Tools page reports four separate numbers for custom tools: registered entries, entries in the node's profile, entries whose declared executable resolves on that node's `PATH`, and entries with no declared executable (“Not verified”). It shows “Other profile” and “Executable not found on this instance” badges and a “This profile only” filter. Availability is a lookup only; the page does not run a tool or claim that it executed successfully. Per-tool usage is inferred from parsed Bash commands and is labeled as such.

A derived image can bake the repository tool bundle and nmap into the pinned worker image, so a fresh deployment needs no manual staging. The local deployment runs the portal and worker from that image while keeping separate databases. Portal-to-worker task handoff is not implemented; see [`docs/inventory-display.md`](docs/inventory-display.md).

See [activity privacy and artifact verification](docs/activity-privacy.md) for access, retention, redaction limits and integrity checks. For development workflow and contribution guidance, read [CONTRIBUTING.md](CONTRIBUTING.md).

## Architecture

```mermaid
flowchart LR
  UI[Web UI] --> API[Go API and SSE]
  API --> Engine[Task engine]
  Engine --> Planner[Planner]
  Engine --> Workers[Workers]
  UI --> Main[Interactive main agent]
  Planner --> Graph[Exploration graph]
  Workers --> Graph
  Main --> Graph
  Graph --> DB[(PostgreSQL)]
  Workers --> Traffic[Traffic recorder]
  Traffic --> DB
```

- The **asset graph** is a shared inventory across tasks.
- The **exploration graph** records each task's goals, intents, facts, findings, and their relationships.
- Recorded traffic and structured reproduction details provide supporting context for finding review and reporting.

## Screens

| Dashboard | Tasks |
| :---: | :---: |
| ![Dashboard](screenshots/dashboard-en.png) | ![Tasks](screenshots/tasks-en.png) |

## Project links

- Source, issues, and releases: [github.com/ChathurangaBW/antifox](https://github.com/ChathurangaBW/antifox)
- Container package: [ghcr.io/chathurangabw/antifox](https://github.com/ChathurangaBW/antifox/pkgs/container/antifox)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- License: [AGPL-3.0](LICENSE)

## Lineage and license

AntiFox began as a fork of ARTEX v0.1.1. Credit to [@Autumn-27](https://github.com/Autumn-27) and ARTEX for the original foundation. This project is distributed under the [GNU Affero General Public License v3.0](LICENSE); use, modification, and network deployment must comply with that license.

## Responsible use

AntiFox is provided **as is**, without warranty. You are responsible for obtaining permission, defining scope, protecting collected data, and complying with applicable law. Do not use it to access, disrupt, or test systems without authorization.
