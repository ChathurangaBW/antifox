# Worker images

Reproducible, tool-complete runtime images for AntiFox workers.

| File | Purpose |
|---|---|
| `Dockerfile` | Builds one image per profile; all tools installed at build time |
| `profiles/*.txt` | Tool list per task type (`recon`, `web`, `windows`, `reporting`) |
| `tools.map` | Installer and version probe for every tool (single source of truth) |
| `locks/<profile>.lock` | Versions actually installed in each built image |
| `install-tools.sh` | Build-time installer driven by `profiles/` + `tools.map` |
| `acceptance.sh` | Verifies every declared tool resolves and reports a version |
| `build.sh` | Pins base digests, builds, verifies as user 10001, records image IDs |
| `egress.sh` | Default-deny egress allowlist (targets, LLM, DB, DNS) |
| `inventory-report.py` | Reconciles registry ↔ profiles ↔ skills and fails on gaps |
| `skills-sync.sh` | Installs the skill library from a git repo at a pinned ref |
| `lock-versions.sh` | Writes or checks `locks/<profile>.lock` from the built image |
| `locks/*.lock` | Exact apt/pipx/pdtm/git/bundle versions per profile |
| `entrypoint.sh` | Prepares writable HOME on `/state`, starts `/app/antifox` |
| `compose.example.yaml` | Hardened runtime template |
| `compose.worker-web.yaml` | Persistent, digest-pinned web worker deployment |
| `egress-reapply.sh` | Restores the allowlist after a container restart |

## Quick start

Host prerequisites for a rootless build with Podman: `podman`, `uidmap`
(sub-UID/GID mapping) and `passt` (container networking). With Docker, only the
daemon is needed.

```bash
# 1. Stage the one tool that ships inside AntiFox releases (vulnx).
unzip antifox-v2.1.34-linux-amd64.zip -d /tmp/antifox-release
BUNDLE=/tmp/antifox-release ./build.sh recon web

# 2. Read the recorded digests; deploy by digest, never by tag.
cat dist/worker-images.txt

# 3. Apply default-deny egress in the running container's network namespace.
./egress.sh apply --pid "$(podman inspect -f '{{.State.Pid}}' <container>)" \
  --target 10.0.0.0/8 --llm 203.0.113.10 --db 198.51.100.5 --dns 1.1.1.1

# 4. Disable runtime installs in AntiFox so every run uses the image.
#    settings: tool_runtime_install=false
```

`reporting` has no scanner tools by design. `recon` needs the bundled `vulnx`
binary; `web` and `windows` do not, so they build without a release package.

## Guarantees

- No package manager is reachable from a task: installs happen only in this
  build, and `tool_runtime_install=false` refuses them at runtime.
- A profile tool without a `tools.map` entry fails the build; there are no
  implicit or fallback installs.
- `acceptance.sh` runs twice: inside the build and as user `10001` at the end.
- Base and builder images are pinned to registry digests by `build.sh`.
- Images run non-root with a read-only root filesystem and one state volume.

See `../worker-tool-profiles.md` for the policy and `image-build.md` for the
operator procedure.
