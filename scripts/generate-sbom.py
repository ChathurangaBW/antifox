#!/usr/bin/env python3
"""Generate and verify the CycloneDX SBOM for an AntiFox release package.

The SBOM is an inventory of what ships: Go modules (go.mod), npm
dependencies (web/package-lock.json), the bundled ProjectDiscovery tool
binaries and source archives (sqlmap, nuclei-templates) with the
SHA-256 of the actual files in the package, and the release ZIPs with
their SHA256SUMS hashes.

  generate --tag v2.1.23 --tools-dir <pkg>/tools --sums SHA256SUMS \
      --out antifox-v2.1.23.cdx.json [--repo-root .]
  verify   --sbom antifox-v2.1.23.cdx.json --tools-dir <pkg>/tools \
      --sums SHA256SUMS

`generate` refuses to emit an SBOM when a packaged file's hash differs
from tools/VERSIONS.txt. `verify` re-checks an SBOM against a tools/
tree and SHA256SUMS and exits non-zero on any mismatch — the release
workflow runs it against the extracted linux/amd64 package before
publishing, so a stale or tampered SBOM fails the release.

Stdlib only. Component order is deterministic (sorted by purl); the
metadata timestamp is the only non-deterministic field.
"""

import argparse
import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Bundled binary tools: VERSIONS.txt key -> GitHub repo (owner/name).
TOOL_REPOS = {
    "nuclei": "projectdiscovery/nuclei",
    "subfinder": "projectdiscovery/subfinder",
    "httpx": "projectdiscovery/httpx",
    "katana": "projectdiscovery/katana",
    "naabu": "projectdiscovery/naabu",
    "vulnx": "projectdiscovery/cvemap",  # CVEMap's current name/binary is vulnx
}

# Bundled source archives: VERSIONS.txt key -> (zip filename, GitHub repo).
ARCHIVE_COMPONENTS = {
    "nuclei-templates": ("nuclei-templates.zip", "projectdiscovery/nuclei-templates"),
    "sqlmap": ("sqlmap.zip", "sqlmapproject/sqlmap"),
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def trimmed(version: str) -> str:
    return version[1:] if version.startswith("v") else version


def parse_versions_txt(tools_dir: Path):
    versions, hashes = {}, {}
    manifest = tools_dir / "VERSIONS.txt"
    if not manifest.is_file():
        raise SystemExit(f"error: {manifest} not found")
    for raw in manifest.read_text().splitlines():
        line = raw.strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.endswith(".sha256"):
            hashes[key[: -len(".sha256")]] = value.strip().lower()
        else:
            versions[key] = value.strip()
    return versions, hashes


def locate(tools_dir: Path, base: str, archive: bool = False) -> Path:
    if archive:
        cand = tools_dir / (base + ".zip")
        if cand.is_file():
            return cand
        raise SystemExit(f"error: bundled archive for {base} missing in {tools_dir}")
    for name in (base, base + ".exe"):
        cand = tools_dir / name
        if cand.is_file():
            return cand
    raise SystemExit(f"error: bundled tool {base} missing in {tools_dir}")


def tool_purl(base: str, repo: str, version: str) -> str:
    return f"pkg:github/{repo}@{trimmed(version)}"


def tool_component(base, repo, version, path, hashes):
    digest = sha256_file(path)
    want = hashes.get(base, "")
    if want and want != digest:
        raise SystemExit(
            f"error: {path.name} sha256 {digest} != VERSIONS.txt {want}; refusing to emit SBOM"
        )
    return {
        "type": "application",
        "name": base,
        "version": trimmed(version),
        "purl": tool_purl(base, repo, version),
        "hashes": [{"alg": "SHA-256", "content": digest}],
        "externalReferences": [
            {"type": "vcs", "url": f"https://github.com/{repo}"},
            {"type": "website", "url": f"https://github.com/{repo}/releases/tag/{version}"},
        ],
    }


def archive_component(base, zip_name, repo, version, tools_dir, hashes):
    path = tools_dir / zip_name
    if not path.is_file():
        raise SystemExit(f"error: bundled archive {zip_name} missing in {tools_dir}")
    digest = sha256_file(path)
    want = hashes.get(base, "")
    if want and want != digest:
        raise SystemExit(
            f"error: {zip_name} sha256 {digest} != VERSIONS.txt {want}; refusing to emit SBOM"
        )
    return {
        "type": "file",
        "name": base,
        "version": trimmed(version),
        "purl": f"pkg:github/{repo}@{trimmed(version)}",
        "hashes": [{"alg": "SHA-256", "content": digest}],
        "externalReferences": [
            {"type": "vcs", "url": f"https://github.com/{repo}"},
            {"type": "website", "url": f"https://github.com/{repo}/releases/tag/{version}"},
        ],
    }


def bundled_components(tools_dir: Path, versions, hashes):
    comps = []
    for base, repo in sorted(TOOL_REPOS.items()):
        if base not in versions:
            continue
        comps.append(tool_component(base, repo, versions[base], locate(tools_dir, base), hashes))
    for base, (zip_name, repo) in sorted(ARCHIVE_COMPONENTS.items()):
        if base not in versions:
            continue
        comps.append(archive_component(base, zip_name, repo, versions[base], tools_dir, hashes))
    return comps


def parse_go_mod(path: Path):
    modules = []
    in_block = False
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        fields = line.split()
        is_require = in_block or (fields and fields[0] == "require")
        if in_block and fields and fields[0] != "require" and len(fields) >= 2:
            modules.append((fields[0], fields[1]))
        elif is_require and len(fields) >= 3:
            modules.append((fields[1], fields[2]))
    return modules


def go_components(repo_root: Path):
    comps = []
    for module, version in parse_go_mod(repo_root / "go.mod"):
        comps.append(
            {
                "type": "library",
                "name": module,
                "version": trimmed(version),
                "purl": f"pkg:golang/{module}@{trimmed(version)}",
            }
        )
    return comps


def npm_components(repo_root: Path):
    lock = json.loads((repo_root / "web" / "package-lock.json").read_text())
    seen = {}
    for key, entry in (lock.get("packages") or {}).items():
        if "node_modules/" not in key:
            continue
        name = key.rsplit("node_modules/", 1)[1]
        version = entry.get("version")
        if not name or not version:
            continue
        seen[(name, version)] = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:npm/{name}@{version}",
        }
    return [seen[k] for k in sorted(seen)]


def parse_sums(path: Path):
    files = {}
    for raw in path.read_text().splitlines():
        fields = raw.split()
        if len(fields) == 2 and len(fields[0]) == 64:
            files[fields[1].lstrip("*")] = fields[0].lower()
    return files


def cmd_generate(args) -> int:
    tools_dir = Path(args.tools_dir)
    versions, hashes = parse_versions_txt(tools_dir)
    components = bundled_components(tools_dir, versions, hashes)
    components += go_components(Path(args.repo_root))
    components += npm_components(Path(args.repo_root))
    components.sort(key=lambda c: c.get("purl", ""))
    files = [
        {"name": name, "hashes": [{"alg": "SHA-256", "content": digest}]}
        for name, digest in sorted(parse_sums(Path(args.sums)).items())
    ]
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"antifox-{args.tag}")),
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "AntiFox", "name": "generate-sbom.py", "version": "1"}],
            "component": {
                "type": "application",
                "name": "antifox",
                "version": trimmed(args.tag),
                "purl": f"pkg:github/chathurangabw/antifox@{trimmed(args.tag)}",
            },
        },
        "components": components,
        "files": files,
    }
    out = Path(args.out)
    out.write_text(json.dumps(sbom, indent=2) + "\n")
    print(
        f"wrote {out}: {len(components)} components "
        f"({sum(1 for c in components if c['purl'].startswith('pkg:golang/'))} go, "
        f"{sum(1 for c in components if c['purl'].startswith('pkg:npm/'))} npm, "
        f"{len(bundled_components(tools_dir, versions, hashes))} bundled), {len(files)} release files"
    )
    return 0


def cmd_verify(args) -> int:
    errors = []
    tools_dir = Path(args.tools_dir)
    versions, hashes = parse_versions_txt(tools_dir)
    sbom = json.loads(Path(args.sbom).read_text())
    by_purl = {c.get("purl", ""): c for c in sbom.get("components") or []}

    def check_component(base, repo, purl, path):
        comp = by_purl.get(purl)
        if comp is None:
            errors.append(f"{base}: component {purl} missing from SBOM")
            return
        if comp.get("version") != trimmed(versions[base]):
            errors.append(
                f"{base}: SBOM version {comp.get('version')} != package {trimmed(versions[base])}"
            )
        actual = sha256_file(path)
        sbom_hashes = {h.get("alg"): (h.get("content") or "").lower() for h in comp.get("hashes") or []}
        if sbom_hashes.get("SHA-256") != actual:
            errors.append(f"{base}: SBOM hash {sbom_hashes.get('SHA-256')} != package file {actual}")
        want = hashes.get(base, "")
        if want and want != actual:
            errors.append(f"{base}: package file {actual} != VERSIONS.txt {want}")

    for base, repo in sorted(TOOL_REPOS.items()):
        if base in versions:
            check_component(base, repo, tool_purl(base, repo, versions[base]), locate(tools_dir, base))
    for base, (zip_name, repo) in sorted(ARCHIVE_COMPONENTS.items()):
        if base in versions:
            check_component(base, repo, f"pkg:github/{repo}@{trimmed(versions[base])}", tools_dir / zip_name)

    sums = parse_sums(Path(args.sums))
    sbom_files = {
        f.get("name"): ((f.get("hashes") or [{}])[0].get("content") or "").lower()
        for f in sbom.get("files") or []
    }
    for name, digest in sorted(sums.items()):
        if sbom_files.get(name) != digest:
            errors.append(f"release file {name}: SBOM hash {sbom_files.get(name)} != SHA256SUMS {digest}")
    if len(sbom_files) != len(sums):
        errors.append(f"SBOM lists {len(sbom_files)} release files, SHA256SUMS lists {len(sums)}")

    purls = list(by_purl)
    if not any(p.startswith("pkg:golang/") for p in purls):
        errors.append("SBOM has no pkg:golang components")
    if not any(p.startswith("pkg:npm/") for p in purls):
        errors.append("SBOM has no pkg:npm components")

    if errors:
        for e in errors:
            print(f"SBOM verification FAILED: {e}", file=sys.stderr)
        return 1
    print(
        f"SBOM verification OK: {len(by_purl)} components, {len(sbom_files)} release files, "
        f"bundled tools/archives match package files and VERSIONS.txt"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--tag", required=True)
    gen.add_argument("--tools-dir", required=True)
    gen.add_argument("--sums", required=True)
    gen.add_argument("--out", required=True)
    gen.add_argument("--repo-root", default=".")
    ver = sub.add_parser("verify")
    ver.add_argument("--sbom", required=True)
    ver.add_argument("--tools-dir", required=True)
    ver.add_argument("--sums", required=True)
    args = parser.parse_args()
    return cmd_generate(args) if args.command == "generate" else cmd_verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
