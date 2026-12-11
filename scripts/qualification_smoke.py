#!/usr/bin/env python3
"""Qualify one published AntiFox ZIP on the host platform.

The harness verifies the ZIP against SHA256SUMS, asks the repository SBOM
verifier to bind the matching CycloneDX document to that exact ZIP, safely
extracts the package, starts the packaged binary twice against a disposable
data directory, and checks health/UI plus clean shutdown on both boots.

It deliberately does not download assets or print credentials. Callers supply
a disposable database through ANTIFOX_PG_DSN and already-downloaded release
files. A JSON report with no DSN/password values is written even on failure.
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import signal
import socket
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sums(path):
    sums = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            sums[parts[-1].lstrip("*")] = parts[0].lower()
    return sums


def redact(text, secrets=()):
    out = text or ""
    for secret in secrets:
        if secret:
            out = out.replace(secret, "***")
    out = re.sub(r"(postgres(?:ql)?://)[^\s\"']+", r"\1***", out, flags=re.I)
    out = re.sub(r"(password\s*[=:]\s*)[^\s\"']+", r"\1***", out, flags=re.I)
    return out


def safe_extract(zip_path, destination, expected_prefix):
    destination.mkdir(parents=True, exist_ok=True)
    app_dir = destination / expected_prefix
    with zipfile.ZipFile(zip_path) as archive:
        for info in archive.infolist():
            name = info.filename
            if not name.startswith(expected_prefix + "/"):
                raise ValueError(f"ZIP entry outside expected root: {name!r}")
            relative = Path(*Path(name[len(expected_prefix) + 1 :]).parts) if name != expected_prefix + "/" else Path()
            if any(part in ("..", "") for part in relative.parts):
                raise ValueError(f"unsafe ZIP entry: {name!r}")
            target = app_dir / relative
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            mode = (info.external_attr >> 16) & 0xFFFF
            if mode & 0o170000 == 0o120000:
                raise ValueError(f"symlink ZIP entry refused: {name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output)
            if os.name != "nt" and mode & 0o111:
                target.chmod(0o755)
    if not app_dir.is_dir():
        raise ValueError("package root was not extracted")
    return app_dir


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def http_get(url, timeout=5):
    request = urllib.request.Request(url, headers={"User-Agent": "antifox-qualification/1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(1024 * 1024)


def log_tail(path, secrets, lines=60):
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "binary log unavailable"
    tail = "\n".join(text.splitlines()[-lines:])
    return redact(tail, secrets)


def wait_for_health(base_url, expected_version, timeout, process, log_path, secrets):
    deadline = time.monotonic() + timeout
    last_error = "no response"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"binary exited early with code {process.returncode}; log tail:\n"
                + log_tail(log_path, secrets)
            )
        try:
            status, body = http_get(base_url + "/api/health", timeout=3)
            if status == 200:
                payload = json.loads(body.decode("utf-8"))
                if payload.get("ok") is True and payload.get("service") == "antifox" and payload.get("version") == expected_version:
                    return payload
                last_error = f"unexpected health payload: {payload!r}"
            else:
                last_error = f"health HTTP {status}"
        except Exception as exc:  # connection refused while the binary installs tools
            last_error = str(exc)
        time.sleep(0.5)
    raise RuntimeError(
        f"health did not become ready within {timeout}s ({last_error}); log tail:\n"
        + log_tail(log_path, secrets)
    )


def stop_process(process):
    if process.poll() is not None:
        return int(process.returncode)
    try:
        if os.name == "nt":
            try:
                process.send_signal(signal.CTRL_BREAK_EVENT)
            except (AttributeError, OSError, ValueError):
                process.terminate()
        else:
            os.killpg(process.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        try:
            process.terminate()
        except OSError:
            pass
    try:
        return int(process.wait(timeout=30))
    except subprocess.TimeoutExpired:
        process.kill()
        return int(process.wait(timeout=30))


def run_one_boot(label, binary, app_dir, data_dir, home_dir, work_dir, expected_version, timeout, secrets):
    log_path = work_dir / "binary.log"
    port = free_port()
    env = os.environ.copy()
    env.pop("ANTIFOX_UI_DIR", None)
    env.pop("ANTIFOX_SELFUPDATE_SMOKE", None)
    env["ANTIFOX_CONFIG"] = str(work_dir / "missing-config.json")
    env["HOME"] = str(home_dir)
    if os.name == "nt":
        env["USERPROFILE"] = str(home_dir)
    command = [
        str(binary),
        "-addr",
        f"127.0.0.1:{port}",
        "-data",
        str(data_dir),
        "-proxy",
        "",
    ]
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True

    with log_path.open("a", encoding="utf-8", errors="replace") as log:
        log.write(f"\n===== qualification boot: {label} =====\n")
        log.flush()
        process = subprocess.Popen(
            command,
            cwd=str(app_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            **kwargs,
        )
        try:
            health = wait_for_health(
                f"http://127.0.0.1:{port}", expected_version, timeout, process, log_path, secrets
            )
            ui_status, _ = http_get(f"http://127.0.0.1:{port}/", timeout=10)
            if ui_status != 200:
                raise RuntimeError(f"UI root returned HTTP {ui_status}")
        finally:
            exit_code = stop_process(process)
    return {
        "health": health,
        "ui_status": ui_status,
        "exit_code_after_signal": exit_code,
        "clean_shutdown": exit_code == 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="release tag, e.g. v2.1.29")
    parser.add_argument("--platform", required=True, help="package platform, e.g. windows/amd64")
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--sbom", required=True, type=Path)
    parser.add_argument("--sums", required=True, type=Path)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=240)
    args = parser.parse_args()

    started = datetime.datetime.now(datetime.timezone.utc)
    work_dir = args.work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "home").mkdir(parents=True, exist_ok=True)
    dsn = os.environ.get("ANTIFOX_PG_DSN", "")
    secrets = [dsn, os.environ.get("PGPASSWORD", "")]
    failures = []
    checks = {
        "zip_checksum": False,
        "sbom_verify": False,
        "extract": False,
        "first_boot_health": False,
        "first_boot_ui": False,
        "first_clean_shutdown": False,
        "second_boot_health": False,
        "second_boot_ui": False,
        "second_clean_shutdown": False,
    }
    report = {
        "schema_version": 1,
        "kind": "antifox-release-qualification",
        "tag": args.tag,
        "platform": args.platform,
        "result": "fail",
        "failures": failures,
        "checks": checks,
        "runner": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "started_at": started.isoformat().replace("+00:00", "Z"),
        "artifact": {"zip_name": args.zip.name},
    }

    zip_hash = None
    app_dir = None
    binary = None
    boots = []

    def fail(check, message):
        checks[check] = False
        failures.append(redact(f"{check}: {message}", secrets))

    try:
        if not dsn:
            raise RuntimeError("ANTIFOX_PG_DSN is not set")
        if not args.zip.is_file() or not args.sbom.is_file() or not args.sums.is_file():
            raise RuntimeError("ZIP, SBOM, or SHA256SUMS input is missing")

        zip_hash = sha256_file(args.zip)
        sums = parse_sums(args.sums)
        sums_match = sums.get(args.zip.name) == zip_hash
        report["artifact"].update(
            {
                "zip_sha256": zip_hash,
                "sha256sums_match": sums_match,
                "sbom_name": args.sbom.name,
                "sbom_sha256": sha256_file(args.sbom),
            }
        )
        checks["zip_checksum"] = bool(sums_match)
        if not sums_match:
            fail("zip_checksum", "ZIP hash does not match SHA256SUMS")

        try:
            sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
            report["artifact"]["sbom_components"] = len(sbom.get("components") or [])
        except Exception as exc:
            fail("sbom_verify", f"cannot read SBOM component count: {exc}")

        generator = args.repo_root / "scripts" / "generate-sbom.py"
        if not generator.is_file():
            fail("sbom_verify", f"repository SBOM verifier not found: {generator}")
        else:
            result = subprocess.run(
                [
                    sys.executable,
                    str(generator),
                    "verify",
                    "--sbom",
                    str(args.sbom),
                    "--platform",
                    args.platform,
                    "--zip-name",
                    args.zip.name,
                    "--zip",
                    str(args.zip),
                    "--sums",
                    str(args.sums),
                ],
                cwd=str(args.repo_root),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=180,
                check=False,
            )
            report["artifact"]["sbom_verify_exit_code"] = result.returncode
            report["artifact"]["sbom_verify_output"] = redact(
                (result.stdout + result.stderr)[-4000:], secrets
            )
            checks["sbom_verify"] = result.returncode == 0 and bool(sums_match)
            if result.returncode != 0:
                fail("sbom_verify", "generate-sbom.py verify returned non-zero")

        expected_prefix = args.zip.stem
        try:
            app_dir = safe_extract(args.zip, work_dir / "extract", expected_prefix)
            binary_name = "antifox.exe" if args.platform.lower().startswith("windows/") else "antifox"
            binary = app_dir / binary_name
            if not binary.is_file():
                raise RuntimeError(f"packaged binary missing: {binary_name}")
            if os.name != "nt":
                binary.chmod(0o755)
            checks["extract"] = True
            report["binary"] = {
                "name": binary_name,
                "sha256": sha256_file(binary),
            }
        except Exception as exc:
            fail("extract", str(exc))

        if app_dir is not None and binary is not None:
            data_dir = work_dir / "data"
            home_dir = work_dir / "home"
            for label, health_check, ui_check, shutdown_check in [
                ("first", "first_boot_health", "first_boot_ui", "first_clean_shutdown"),
                ("second", "second_boot_health", "second_boot_ui", "second_clean_shutdown"),
            ]:
                try:
                    boot = run_one_boot(
                        label,
                        binary,
                        app_dir,
                        data_dir,
                        home_dir,
                        work_dir,
                        args.tag,
                        args.timeout_seconds,
                        secrets,
                    )
                    boots.append({label: boot})
                    checks[health_check] = bool(boot["health"].get("ok"))
                    checks[ui_check] = boot["ui_status"] == 200
                    checks[shutdown_check] = bool(boot["clean_shutdown"])
                    if not checks[health_check]:
                        fail(health_check, "health payload did not report ok")
                    if not checks[ui_check]:
                        fail(ui_check, f"UI returned HTTP {boot['ui_status']}")
                    if not checks[shutdown_check]:
                        fail(
                            shutdown_check,
                            f"process exit code after signal was {boot['exit_code_after_signal']}",
                        )
                except Exception as exc:
                    fail(health_check, str(exc))
                    checks[ui_check] = False
                    checks[shutdown_check] = False
                    break

        if boots:
            report["boots"] = boots
    except Exception as exc:
        failures.append(redact(str(exc), secrets))
    finally:
        finished = datetime.datetime.now(datetime.timezone.utc)
        report["finished_at"] = finished.isoformat().replace("+00:00", "Z")
        report["duration_seconds"] = round((finished - started).total_seconds(), 3)
        report["result"] = "pass" if not failures and all(checks.values()) else "fail"
        if report["result"] != "pass" and not failures:
            failures.append("one or more qualification checks failed")
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        if report["result"] != "pass":
            print(f"binary log tail:\n{log_tail(work_dir / 'binary.log', secrets)}", file=sys.stderr)

    return 0 if report["result"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
