# Worker tool profiles

How AntiFox decides which command-line tools a worker can use, and how a
deployment makes that reproducible. The executable implementation lives in
`deploy/worker/`; start with `deploy/worker/README.md`.

## Principle

A tool is available because the deployment provisioned it, not because an
agent installed it mid-task. Runtime installation makes a run depend on the
network, on the host's package manager, and on whatever version happened to be
latest; two runs of the same task can then differ silently.

## Sources of tools

| Source | Location | Managed by |
|---|---|---|
| Worker image | everything in `deploy/worker/profiles/<name>.txt` | `deploy/worker/install-tools.sh` at image build time |
| Runtime bundle | AntiFox release `tools/` → `<data>/bin` | `installBundledTools` at startup, hash-verified against `tools/VERSIONS.txt` |
| Agent runtime install | `ensure_kali_tool` | allowed only when `tool_runtime_install` is unset/true |

For a client deployment the worker image is the source of truth. The release
bundle and runtime installer remain available for standalone installs.

## Profiles

One image per task type rather than one image with everything:

| Profile | Contents | Used for |
|---|---|---|
| `recon` | subfinder, httpx, naabu, dnsx, vulnx, nmap, seclists | asset and service discovery |
| `web` | katana, nuclei + templates, sqlmap, ffuf, gobuster, feroxbuster, nikto, whatweb, wafw00f, testssl, sslscan, arjun, jwt_tool, seclists | web application assessment |
| `windows` | nmap, impacket, netexec, certipy, seclists | AD/Windows assessment |
| `re` | metasploit, gdb, radare2, binwalk, strace, ltrace, binutils, file, upx, pwntools, seclists | reverse engineering and exploit development |
| `reporting` | no scanners | write-up, evidence review |

A worker pulls exactly one profile by image digest.

## Manifest format

Two files drive a build:

- `deploy/worker/profiles/<name>.txt` — one tool name per line, comments
  allowed. This is the complete allowlist for the profile.
- `deploy/worker/tools.map` — the installer for each tool:
  `tool|method|package|check|version_flag|entry`, where method is `apt`,
  `pdtm`, `pipx`, `git`, `bundle`, or `templates`.

Rules:

- A profile tool with no `tools.map` row fails the build; there are no implicit
  or fallback installs.
- A `bundle` tool missing from `deploy/worker/bundle/` fails the build with the
  exact source path to provide. When the release `tools/VERSIONS.txt` is
  present, the binary hash is verified and a mismatch fails the build.
- Base and builder images are resolved to registry digests by `build.sh`; the
  resulting image digest is the artifact identity.

## Build and verify

```bash
cd deploy/worker
BUNDLE=/path/to/unzipped-release ./build.sh recon web
cat dist/worker-images.txt
```

`build.sh` installs only the declared tools, runs `acceptance.sh` in the build
and again as user `10001`, then records profile, image ID, and base digest in
`dist/worker-images.txt`. It never pushes.

## Runtime install policy

Setting `tool_runtime_install`:

| Value | Behaviour |
|---|---|
| unset / `true` / `1` | `ensure_kali_tool` may install or update (legacy default) |
| `false` / `0` / `off` | status-only; installs are refused with an explanatory error |

Recommended for shared or client deployments:

```sql
INSERT INTO settings(key,value) VALUES ('tool_runtime_install','false')
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;
```

Every install or update attempt is written to the audit log with actor
`agent`, the tool name, and success or failure.

## Isolation requirements

- Non-root, read-only root filesystem, one writable workspace.
- No host filesystem mounts, no Docker socket, no host network namespace.
- Egress allowlist: the authorized target scope, the LLM API, and the platform
  database only (`deploy/worker/egress.sh` generates the default-deny rules).
- A fresh worker per task, destroyed afterwards.

## Skill alignment

Skills must match the profile. An agent should only see instructions for tools
present in its image; `db/skill_visibility_test.go` enforces that every shipped
skill is either bound by default or deliberately excluded.

## Evidence and acceptance

For each task record: profile name, image digest, tool versions, egress policy,
and artifact hashes. `dist/worker-images.txt` and `dist/acceptance-<profile>.txt`
provide the first two locally.

Acceptance test for a new profile:

1. A fresh worker starts and every profile tool resolves on `PATH`.
2. A tool missing from the profile or map is reported unavailable, not installed.
3. A connection to a destination outside the egress allowlist is refused.
4. With `tool_runtime_install=false`, an install request is refused and audited.
5. The recorded profile, digest, and versions match the running task.
