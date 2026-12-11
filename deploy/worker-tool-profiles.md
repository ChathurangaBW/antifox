# Worker tool profiles

How AntiFox decides which command-line tools a worker can use, and how a
deployment makes that reproducible.

## Principle

A tool is available because the deployment provisioned it, not because an
agent installed it mid-task. Runtime installation makes a run depend on the
network, on the host's package manager, and on whatever version happened to be
latest; two runs of the same task can then differ silently.

## Sources of tools

| Source | Location | Managed by |
|---|---|---|
| Bundled tools (nuclei, subfinder, httpx, katana, naabu, vulnx, sqlmap, nuclei-templates) | release package `tools/` → `<data>/bin` | `installBundledTools` at startup, hash-verified against `tools/VERSIONS.txt` |
| Catalog tools (nmap, ffuf, gobuster, nikto, …) | worker image | deployment operator |
| Python helpers (arjun, impacket, …) | worker image, pinned wheels | deployment operator |

The `ensure_kali_tool` agent tool exposes the catalog for status and, when
allowed by policy, installation.

## Profiles

Keep one image per task type rather than one image with everything:

| Profile | Typical contents | Used for |
|---|---|---|
| `recon` | subfinder, httpx, naabu, nmap, vulnx | asset and service discovery |
| `web` | katana, ffuf, nuclei, sqlmap, arjun, nikto | web assessment |
| `windows` | nmap, impacket, netexec-style clients, certipy | AD/Windows assessment |
| `reporting` | no scanners | write-up, evidence review |

A worker pulls exactly one profile by image digest.

## Manifest format

Each profile ships a plain-text manifest next to its Dockerfile:

```
# deploy/worker/profiles/web.txt
nuclei=v3.11.1   sha256=f270…
httpx=v1.13.1    sha256=f38e…
sqlmap=1.10      sha256=97b8…
```

Rules:

- Every entry needs a version and a SHA-256.
- Builds fail on an unknown, unpinned, or hash-mismatched entry.
- The manifest is the only source of truth; the image sets `PATH` explicitly.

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
  database only.
- A fresh worker per task, destroyed afterwards.

## Skill alignment

Skills must match the profile. An agent should only see instructions for tools
present in its image; `db/skill_visibility_test.go` enforces that every shipped
skill is either bound by default or deliberately excluded.

## Evidence and acceptance

For each task record: profile name, image digest, manifest hash, tool versions,
egress policy, and artifact hashes.

Acceptance test for a new profile:

1. A fresh worker starts and every manifest tool resolves on `PATH`.
2. A tool missing from the manifest is reported as unavailable, not installed.
3. A connection to a destination outside the egress allowlist is refused.
4. With `tool_runtime_install=false`, an install request is refused and audited.
5. The recorded profile, digest, and versions match the running task.
