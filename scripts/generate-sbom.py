#!/usr/bin/env python3
"""Generate and verify the CycloneDX SBOM for an AntiFox release package.

The SBOM is an inventory of what ships: Go modules (go.mod), npm
dependencies (web/package-lock.json), the bundled ProjectDiscovery tool
binaries and source archives (sqlmap, nuclei-templates) with the
SHA-256 of the actual files in the package, and the release ZIPs
themselves (as file components with their SHA256SUMS hashes). The
document targets CycloneDX spec version 1.5 (see the vendored
scripts/bom-1.5.schema.json); only schema-valid fields are emitted.

  generate --tag v2.1.24 --platform linux/amd64 \
      --zip-name antifox-v2.1.24-linux-amd64.zip --zip <pkg>.zip \
      --sums SHA256SUMS \
      --out antifox-v2.1.24-linux-amd64.cdx.json [--repo-root .]
  verify   --sbom antifox-v2.1.24-linux-amd64.cdx.json \
      --platform linux/amd64 --zip-name antifox-v2.1.24-linux-amd64.zip \
      --zip <pkg>.zip --sums SHA256SUMS

Each SBOM is bound to exactly one platform package: its serial number
derives from tag+platform, and its sole release-zip file component is
that package's ZIP with the SHA256SUMS digest. The bundled-tool
inventory is read from INSIDE the ZIP itself (--zip), and the ZIP's
own SHA-256 must equal its SHA256SUMS entry: generation refuses, and
verification fails, if the bytes on disk are not the bytes the sums
describe. A separately extracted tools/ tree is never trusted — there
is no --tools-dir. Verifying an SBOM against another platform's ZIP
(or platform) fails.

Schema conformance is checked separately with
scripts/validate-sbom-schema.js (Node/Ajv against the vendored
official CycloneDX 1.5 schema in scripts/bom-1.5.schema.json).

The required bundle inventory (six binaries + both archives) is fixed
in this script, never inferred from the incoming VERSIONS.txt: a
package missing a required component fails generation/verification
even if its manifest also omits it. `generate` refuses to emit an SBOM
when a file inside the ZIP hashes differently from the ZIP's own
tools/VERSIONS.txt. `verify` re-checks an SBOM against the ZIP itself
and SHA256SUMS and exits non-zero on any mismatch — the release
workflow runs it per platform package (plus the schema validator)
before publishing, so a stale, incomplete, or tampered SBOM fails the
release.

Stdlib only. Component order is deterministic (sorted by purl, then
name); the metadata timestamp is the only non-deterministic field.
"""

import argparse
import hashlib
import json
import sys
import uuid
import zipfile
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


def parse_versions_text(text: str):
    versions, hashes = {}, {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.endswith(".sha256"):
            hashes[key[: -len(".sha256")]] = value.strip().lower()
        else:
            versions[key] = value.strip()
    return versions, hashes


def package_tools(zf: zipfile.ZipFile):
    """Map relpath -> ZipInfo for the ZIP's tools/ tree. The tree is
    located by its VERSIONS.txt, so both layouts work: a top-level
    tools/ directory and the release layout
    <name>/tools/ inside the archive. Reading the inventory from the
    ZIP itself is what binds the SBOM to the actual package bytes —
    a separately extracted tree could belong to any package."""
    by_prefix = {}
    for info in zf.infolist():
        if info.is_dir():
            continue
        name = info.filename
        if name.startswith("tools/"):
            prefix, rel = "tools/", name[len("tools/"):]
        else:
            idx = name.find("/tools/")
            if idx < 0:
                continue
            rel = name[idx + len("/tools/"):]
            prefix = name[: idx + len("/tools/")]
        by_prefix.setdefault(prefix, {})[rel] = info
    for entries in by_prefix.values():
        if "VERSIONS.txt" in entries:
            return entries
    raise SystemExit("error: no tools/VERSIONS.txt found inside the package ZIP")


def entry_digest(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    h = hashlib.sha256()
    with zf.open(info) as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def locate_entry(entries, base: str):
    for name in (base, base + ".exe"):
        if name in entries:
            return entries[name]
    return None


def tool_purl(repo: str, version: str) -> str:
    return f"pkg:github/{repo}@{trimmed(version)}"


def checked_digest(base: str, digest: str, hashes) -> str:
    want = hashes.get(base, "")
    if not want:
        # Checksums are part of the required inventory: presence of the
        # file alone is never trusted.
        raise SystemExit(
            f"error: VERSIONS.txt has no sha256 for {base} (required checksum missing); "
            f"refusing to emit SBOM"
        )
    if want != digest:
        raise SystemExit(
            f"error: {base} sha256 {digest} != VERSIONS.txt {want}; refusing to emit SBOM"
        )
    return digest


def tool_component(base, repo, version, digest):
    return {
        "type": "application",
        "name": base,
        "version": trimmed(version),
        "purl": tool_purl(repo, version),
        "hashes": [{"alg": "SHA-256", "content": digest}],
        "externalReferences": [
            {"type": "vcs", "url": f"https://github.com/{repo}"},
            {"type": "website", "url": f"https://github.com/{repo}/releases/tag/{version}"},
        ],
    }


def archive_component(base, repo, version, digest):
    return {
        "type": "file",
        "name": base,
        "version": trimmed(version),
        "purl": tool_purl(repo, version),
        "hashes": [{"alg": "SHA-256", "content": digest}],
        "externalReferences": [
            {"type": "vcs", "url": f"https://github.com/{repo}"},
            {"type": "website", "url": f"https://github.com/{repo}/releases/tag/{version}"},
        ],
    }


def bundled_components(zf: zipfile.ZipFile, entries, versions, hashes):
    """Required bundle components, hashed from inside the ZIP. The
    inventory is fixed here: a package missing a required tool/archive
    (file, version, or checksum) fails even if its VERSIONS.txt also
    omits it."""
    comps = []
    for base, repo in sorted(TOOL_REPOS.items()):
        if not versions.get(base, "").strip():
            raise SystemExit(
                f"error: packaged bundle is incomplete: VERSIONS.txt has no (non-empty) version for {base} "
                f"(required inventory is fixed by the generator, not the manifest)"
            )
        info = locate_entry(entries, base)
        if info is None:
            raise SystemExit(f"error: bundled tool {base} missing inside the package ZIP")
        digest = checked_digest(base, entry_digest(zf, info), hashes)
        comps.append(tool_component(base, repo, versions[base], digest))
    for base, (zip_name, repo) in sorted(ARCHIVE_COMPONENTS.items()):
        if not versions.get(base, "").strip():
            raise SystemExit(
                f"error: packaged bundle is incomplete: VERSIONS.txt has no (non-empty) version for {base} "
                f"(required inventory is fixed by the generator, not the manifest)"
            )
        if zip_name not in entries:
            raise SystemExit(f"error: bundled archive {zip_name} missing inside the package ZIP")
        digest = checked_digest(base, entry_digest(zf, entries[zip_name]), hashes)
        comps.append(archive_component(base, repo, versions[base], digest))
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


def checked_zip_digest(zip_path: Path, zip_name: str, sums) -> str:
    """Hash the actual ZIP file and require it to equal its
    SHA256SUMS entry. This is what binds generation to the exact
    bytes users download: without it, a tools/ tree extracted from
    any other package would happily produce a valid-looking SBOM."""
    if zip_path.name != zip_name:
        raise SystemExit(f"error: --zip basename {zip_path.name} != --zip-name {zip_name}")
    if not zip_path.is_file():
        raise SystemExit(f"error: package ZIP {zip_path} not found")
    if zip_name not in sums:
        raise SystemExit(f"error: {zip_name} not found in SHA256SUMS; cannot bind SBOM to its package")
    actual = sha256_file(zip_path)
    if sums[zip_name] != actual:
        raise SystemExit(
            f"error: {zip_path.name} sha256 {actual} != SHA256SUMS {sums[zip_name]}; "
            f"refusing to emit SBOM for bytes the sums do not describe"
        )
    return actual


def zip_components(digest: str, zip_name: str) -> list:
    """The SBOM's own platform ZIP as a file component (top-level
    `files` is not part of CycloneDX 1.5 and must not be emitted).
    Each per-platform SBOM lists exactly its own ZIP — with the
    digest computed from the file itself — so documents for different
    platforms are distinguishable and cross-verification fails."""
    return [
        {
            "type": "file",
            "name": zip_name,
            "hashes": [{"alg": "SHA-256", "content": digest}],
        }
    ]


def cmd_generate(args) -> int:
    zip_path = Path(args.zip)
    sums = parse_sums(Path(args.sums))
    zip_digest = checked_zip_digest(zip_path, args.zip_name, sums)
    with zipfile.ZipFile(zip_path) as zf:
        entries = package_tools(zf)
        versions, hashes = parse_versions_text(zf.read(entries["VERSIONS.txt"]).decode("utf-8"))
        bundled = bundled_components(zf, entries, versions, hashes)
    zips = zip_components(zip_digest, args.zip_name)
    components = bundled + go_components(Path(args.repo_root)) + npm_components(Path(args.repo_root)) + zips
    components.sort(key=lambda c: (c.get("purl") or "", c["name"]))
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:"
        + str(uuid.uuid5(uuid.NAMESPACE_URL, f"antifox-{args.tag}-{args.platform}")),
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
    }
    out = Path(args.out)
    out.write_text(json.dumps(sbom, indent=2) + "\n")
    print(
        f"wrote {out}: {len(components)} components "
        f"({sum(1 for c in components if c.get('purl','').startswith('pkg:golang/'))} go, "
        f"{sum(1 for c in components if c.get('purl','').startswith('pkg:npm/'))} npm, "
        f"{len(bundled)} bundled, bound to {args.zip_name} ({args.platform}))"
    )
    return 0


def cmd_verify(args) -> int:
    errors = []
    zip_path = Path(args.zip)
    sums = parse_sums(Path(args.sums))
    # Bind verification to the actual ZIP bytes: the file must hash to
    # its SHA256SUMS entry, its basename must be the expected package,
    # and the bundled inventory below is read from inside this ZIP —
    # never from a separately extracted tree.
    actual_zip_digest = None
    if zip_path.name != args.zip_name:
        errors.append(f"--zip basename {zip_path.name} != --zip-name {args.zip_name}")
    if not zip_path.is_file():
        errors.append(f"package ZIP {zip_path} not found")
    elif args.zip_name not in sums:
        errors.append(f"{args.zip_name}: not found in SHA256SUMS")
    else:
        actual_zip_digest = sha256_file(zip_path)
        if sums[args.zip_name] != actual_zip_digest:
            errors.append(
                f"release zip {args.zip_name}: file sha256 {actual_zip_digest} != SHA256SUMS {sums[args.zip_name]}"
            )
    zf = None
    entries = {}
    versions, hashes = {}, {}
    if zip_path.is_file():
        try:
            zf = zipfile.ZipFile(zip_path)
            entries = package_tools(zf)
            versions, hashes = parse_versions_text(zf.read(entries["VERSIONS.txt"]).decode("utf-8"))
        except (zipfile.BadZipFile, SystemExit, KeyError, UnicodeDecodeError) as exc:
            errors.append(f"cannot read bundled inventory from {zip_path}: {exc}")
            zf = None
    sbom = json.loads(Path(args.sbom).read_text())
    by_purl = {c["purl"]: c for c in sbom.get("components") or [] if c.get("purl")}
    for c in sbom.get("components") or []:
        if not c.get("purl") and not (
            c.get("type") == "file" and (c.get("name") or "").endswith(".zip")
        ):
            errors.append(f"purl-less component {c.get('name')!r} is not a release-zip file component")

    def check_component(base, purl, info):
        comp = by_purl.get(purl)
        if comp is None:
            errors.append(f"{base}: component {purl} missing from SBOM")
            return
        if comp.get("version") != trimmed(versions[base]):
            errors.append(
                f"{base}: SBOM version {comp.get('version')} != package {trimmed(versions[base])}"
            )
        actual = entry_digest(zf, info)
        sbom_hashes = {h.get("alg"): (h.get("content") or "").lower() for h in comp.get("hashes") or []}
        if sbom_hashes.get("SHA-256") != actual:
            errors.append(f"{base}: SBOM hash {sbom_hashes.get('SHA-256')} != ZIP entry {actual}")
        want = hashes.get(base, "")
        if not want:
            errors.append(f"{base}: VERSIONS.txt has no sha256 (required checksum missing)")
        elif want != actual:
            errors.append(f"{base}: ZIP entry {actual} != VERSIONS.txt {want}")

    if zf is not None:
        for base, repo in sorted(TOOL_REPOS.items()):
            if not versions.get(base, "").strip():
                errors.append(f"{base}: required bundle component missing/blank version in package VERSIONS.txt")
                continue
            info = locate_entry(entries, base)
            if info is None:
                errors.append(f"{base}: bundled tool missing inside the package ZIP")
                continue
            check_component(base, tool_purl(repo, versions[base]), info)
        for base, (zip_name, repo) in sorted(ARCHIVE_COMPONENTS.items()):
            if not versions.get(base, "").strip():
                errors.append(f"{base}: required bundle component missing/blank version in package VERSIONS.txt")
                continue
            if zip_name not in entries:
                errors.append(f"{base}: bundled archive {zip_name} missing inside the package ZIP")
                continue
            check_component(base, tool_purl(repo, versions[base]), entries[zip_name])
    sbom_zips = {}
    for c in sbom.get("components") or []:
        if not c.get("purl") and (c.get("name") or "").endswith(".zip"):
            digests = {h.get("alg"): (h.get("content") or "").lower() for h in c.get("hashes") or []}
            sbom_zips[c["name"]] = digests.get("SHA-256", "")
    # The SBOM must be bound to exactly the expected platform package:
    # one zip file component, named --zip-name, whose digest equals
    # BOTH the SHA256SUMS entry and the actual ZIP file's digest, with
    # a serial number derived from tag+platform. Verifying against
    # another platform's ZIP/platform therefore fails.
    if args.zip_name not in sums:
        errors.append(f"{args.zip_name}: not found in SHA256SUMS")
    elif sbom_zips.get(args.zip_name) != sums[args.zip_name]:
        errors.append(
            f"release zip {args.zip_name}: SBOM hash {sbom_zips.get(args.zip_name)} != SHA256SUMS {sums[args.zip_name]}"
        )
    if actual_zip_digest is not None and sbom_zips.get(args.zip_name) != actual_zip_digest:
        errors.append(
            f"release zip {args.zip_name}: SBOM hash {sbom_zips.get(args.zip_name)} != actual ZIP file {actual_zip_digest}"
        )
    if set(sbom_zips) != {args.zip_name}:
        errors.append(
            f"SBOM zip components {sorted(sbom_zips)} do not equal exactly the bound package {[args.zip_name]}"
        )
    meta_version = ((sbom.get("metadata") or {}).get("component") or {}).get("version", "")
    expected_serial = "urn:uuid:" + str(
        uuid.uuid5(uuid.NAMESPACE_URL, f"antifox-v{meta_version}-{args.platform}")
    )
    if sbom.get("serialNumber") != expected_serial:
        errors.append(
            f"serialNumber {sbom.get('serialNumber')} != expected {expected_serial} for platform {args.platform}"
        )

    purls = list(by_purl)
    if not any(p.startswith("pkg:golang/") for p in purls):
        errors.append("SBOM has no pkg:golang components")
    if not any(p.startswith("pkg:npm/") for p in purls):
        errors.append("SBOM has no pkg:npm components")

    if zf is not None:
        zf.close()
    if errors:
        for e in errors:
            print(f"SBOM verification FAILED: {e}", file=sys.stderr)
        return 1
    print(
        f"SBOM verification OK: {len(by_purl)} purl components, {len(sbom_zips)} release zips, "
        f"bundled tools/archives match the ZIP's entries and VERSIONS.txt, "
        f"ZIP digest matches SHA256SUMS and the SBOM component"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--tag", required=True)
    gen.add_argument("--platform", required=True, help="e.g. linux/amd64")
    gen.add_argument("--zip-name", required=True, help="the platform ZIP this SBOM binds to")
    gen.add_argument("--zip", required=True, help="path to that ZIP file itself (inventory is read from inside it)")
    gen.add_argument("--sums", required=True)
    gen.add_argument("--out", required=True)
    gen.add_argument("--repo-root", default=".")
    ver = sub.add_parser("verify")
    ver.add_argument("--sbom", required=True)
    ver.add_argument("--platform", required=True, help="e.g. linux/amd64")
    ver.add_argument("--zip-name", required=True, help="the platform ZIP this SBOM must bind to")
    ver.add_argument("--zip", required=True, help="path to that ZIP file itself (inventory is read from inside it)")
    ver.add_argument("--sums", required=True)
    args = parser.parse_args()
    return cmd_generate(args) if args.command == "generate" else cmd_verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
