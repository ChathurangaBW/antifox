# Worker image build (operator procedure)

This is the executable procedure behind `worker-tool-profiles.md`. The image is
defined in this directory and built by `build.sh`; nothing is installed during a
task.

## 1. Prepare

Requirements: Docker 23+ with BuildKit (the default) or Podman 4.4+, network
access at build time, and the AntiFox release package for the profile that needs
bundled tools (`vulnx` in `recon`).

```bash
unzip antifox-v2.1.34-linux-amd64.zip -d /tmp/antifox-release
cd deploy/worker
BUNDLE=/tmp/antifox-release ./build.sh recon web
```

Profiles without bundle dependencies build on their own:

```bash
./build.sh web windows reporting
```

## 2. What the build does

1. Resolves `docker.io/kalilinux/kali-rolling` and
   `docker.io/library/golang:1.25-bookworm` to registry
   digests and passes those to the Dockerfile. An unpinned base aborts the build.
2. Installs exactly the tools listed in `profiles/<name>.txt`, using
   `tools.map` for the installer of each tool:
   - `apt` — distribution packages;
   - `pdtm` — ProjectDiscovery release binaries, built in a separate stage;
   - `pipx` — pinned Python tools;
   - `bundle` — binaries from the AntiFox release package;
   - `templates` — nuclei templates cloned at build time.
3. Runs `acceptance.sh` during the build, then again as user `10001`.
4. Records image ID, base digest, profile, and acceptance output in `dist/`.

A profile entry without a `tools.map` row, a missing bundle file, a bundle hash
that does not match the release `tools/VERSIONS.txt`, or a tool that does not
resolve fails the build. There are no implicit installs.

## 3. Version locks

Every built image has a lock at `locks/<profile>.lock`, captured from the image
itself: apt package versions, pipx package versions, ProjectDiscovery binary
hashes, git commits for cloned tools, bundled-binary hashes, and the nuclei
templates commit.

```bash
./lock-versions.sh --all          # write/refresh all locks
./lock-versions.sh --all --check  # fail if an image no longer matches its lock
```

A changed lock means an image was rebuilt with different tool versions; review
the diff and commit it deliberately. `--check` is the reproducibility gate for
a release.

## 4. Deploy

Use the image digest from `dist/worker-images.txt`, not the tag:

```bash
docker image inspect --format '{{.Id}}' antifox-worker-web:local
```

`compose.example.yaml` is the hardened template: non-root, read-only root
filesystem, dropped capabilities, no host network, one state volume.

## 5. Apply egress rules
Default policy is DROP; only the engagement scope, the LLM API, the platform
database, and the approved resolver are reachable. Review first, then apply in
the container's network namespace:

```bash
./egress.sh print --target 10.0.0.0/8 --llm 203.0.113.10 --db 198.51.100.5 --dns 1.1.1.1
./egress.sh apply --pid "$(docker inspect -f '{{.State.Pid}}' antifox-worker-1)" \
  --target 10.0.0.0/8 --llm 203.0.113.10 --db 198.51.100.5 --dns 1.1.1.1
./egress.sh verify --pid "$(docker inspect -f '{{.State.Pid}}' antifox-worker-1)"
```

Package repositories, cloud metadata, and every unlisted destination are denied.

## 6. Disable runtime installs
Set once per deployment:

```sql
INSERT INTO settings(key,value) VALUES ('tool_runtime_install','false')
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;
```

With this set, `ensure_kali_tool` is status-only and records every refused or
attempted install in the audit log. Tools come from the image or not at all.

## 7. Skills from a git repository

AntiFox reads skills from `ANTIFOX_SKILL_DIR` (or config `skill_dir`), falling
back to `<data>/skills`. Sync the library from a repository instead of editing
the deployment host:

```bash
# Exact mirror at a pinned commit; provenance recorded in the destination.
./skills-sync.sh --repo https://github.com/ChathurangaBW/antifox \
  --ref v2.1.34 --subdir skills --dest /path/to/state/skills-src --prune

# The worker/compose then points at that directory:
#   ANTIFOX_SKILL_DIR=/state/skills-src
```

The sync validates every folder has `SKILL.md` before touching the destination,
so a broken repo cannot leave a half-synced library. `.skills-provenance.json`
records repo, requested ref, resolved commit, and timestamp. Use `--force`
instead of `--prune` to keep local-only skills.

## Acceptance checks

| # | Check | Where |
|---|---|---|
| 1 | Every profile tool resolves and prints a version | `acceptance.sh`, run twice in the build |
| 2 | A tool absent from `tools.map` or the bundle fails the build | `install-tools.sh`, `acceptance.sh` |
| 3 | Egress outside the allowlist is refused | `egress.sh apply` + `verify` |
| 4 | Runtime install is refused and audited | `tool_runtime_install=false` + server tests |
| 5 | The task record carries profile and image digest | `dist/worker-images.txt` + deployment metadata |

## Deployment verification (performed on this build)

The `recon` image was deployed as a live AntiFox instance against a separate
database and checked end to end:

| Check | Result |
|---|---|
| Container starts non-root | `uid=10001(worker)` |
| Health endpoint | `{"ok":true,"service":"antifox","version":"v2.1.34"}` |
| UI route | `GET /login` → HTTP 200 |
| Egress applied in the container netns | `nft -f` via `podman unshare -- nsenter` |
| Allowed: DNS to the approved resolver | TCP 1.1.1.1:53 → ALLOWED |
| Allowed: engagement scope | TCP 10.129.245.6:80 → ALLOWED |
| Blocked: non-allowlisted port | TCP 1.1.1.1:443 → BLOCKED |
| Blocked: non-allowlisted resolver | TCP 8.8.8.8:53 → BLOCKED |
| Service health after default-deny applied | still healthy |

The test container, its volume, and its database were removed afterwards.
Images stay local until a private registry is chosen; publish by digest.

## Persistent worker deployment

`compose.worker-web.yaml` pins the web image by manifest digest and runs it
hardened with `restart: unless-stopped`:

```bash
podman-compose --in-pod false -f compose.worker-web.yaml up -d
```

`--in-pod false` is required: the UID mapping that lets the container read the
PostgreSQL socket conflicts with Podman's default pod.

Egress rules live in the container network namespace, so they are lost when the
container restarts. The `antifox-worker-egress` systemd user timer re-applies
them every minute from `~/.config/antifox/worker-egress.env` (idempotent: it
skips when the table already exists). Enable it once:

```bash
systemctl --user enable --now antifox-worker-egress.timer
```

Recorded evidence for the running deployment: `dist/deployment-web.txt`.
