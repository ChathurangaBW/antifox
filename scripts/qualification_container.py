#!/usr/bin/env python3
"""Qualify the published AntiFox container image on a Docker host.

Starts the exact image reference supplied by the caller beside a disposable
pgvector PostgreSQL container, checks health/UI before and after a container
restart, runs the repository runtime inventory inside the image, and records
the image/binary digests. Credentials are generated locally, never written to
the report, and all containers/networks created by this harness are removed.
"""

import argparse
import datetime
import json
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run(cmd, timeout=180, check=False):
    try:
        result = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except OSError as exc:
        result = subprocess.CompletedProcess(cmd, 127, "", str(exc))
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {cmd[0]} ...\n"
            + (result.stdout + result.stderr)[-4000:]
        )
    return result


def docker(*args, timeout=180, check=False):
    return run(["docker", *args], timeout=timeout, check=check)


def http_get(url, timeout=5):
    request = urllib.request.Request(url, headers={"User-Agent": "antifox-qualification/1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(1024 * 1024)


def wait_for_health(base_url, expected_version, timeout):
    deadline = time.monotonic() + timeout
    last = "no response"
    while time.monotonic() < deadline:
        try:
            status, body = http_get(base_url + "/api/health", timeout=3)
            if status == 200:
                payload = json.loads(body.decode("utf-8"))
                if payload.get("ok") is True and payload.get("service") == "antifox" and payload.get("version") == expected_version:
                    return payload
                last = f"unexpected health payload: {payload!r}"
            else:
                last = f"health HTTP {status}"
        except Exception as exc:
            last = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"container health did not become ready within {timeout}s ({last})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--image", required=True, help="fully qualified image reference")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=300)
    args = parser.parse_args()

    started = datetime.datetime.now(datetime.timezone.utc)
    work = args.work_dir.resolve()
    data_dir = work / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    failures = []
    checks = {
        "image_pull_or_present": False,
        "postgres_ready": False,
        "first_boot_health": False,
        "first_boot_ui": False,
        "runtime_inventory": False,
        "restart_health": False,
        "restart_ui": False,
    }
    suffix = f"{int(time.time())}-{secrets.token_hex(3)}"
    network = f"antifox-qual-net-{suffix}"
    db_name = f"antifox-qual-db-{suffix}"
    app_name = f"antifox-qual-app-{suffix}"
    password = secrets.token_urlsafe(24)
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    report = {
        "schema_version": 1,
        "kind": "antifox-release-qualification",
        "tag": args.tag,
        "platform": "container/linux/amd64",
        "result": "fail",
        "failures": failures,
        "checks": checks,
        "image": {"reference": args.image},
        "started_at": started.isoformat().replace("+00:00", "Z"),
    }

    def fail(check, message):
        checks[check] = False
        failures.append(f"{check}: {message}".replace(password, "***"))

    try:
        if run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=30).returncode != 0:
            raise RuntimeError("Docker daemon is not available")

        pull = docker("pull", args.image, timeout=900)
        if pull.returncode != 0:
            fail("image_pull_or_present", (pull.stdout + pull.stderr)[-1000:])
        else:
            checks["image_pull_or_present"] = True
            inspect = docker("image", "inspect", "--format", "{{json .RepoDigests}}", args.image)
            if inspect.returncode == 0:
                try:
                    report["image"]["repo_digests"] = json.loads(inspect.stdout)
                except Exception:
                    pass
            image_id = docker("image", "inspect", "--format", "{{.Id}}", args.image)
            if image_id.returncode == 0:
                report["image"]["id"] = image_id.stdout.strip()

        docker("network", "create", network, check=True)
        db = docker(
            "run", "-d", "--rm",
            "--name", db_name,
            "--network", network,
            "-e", "POSTGRES_USER=antifox",
            "-e", f"POSTGRES_PASSWORD={password}",
            "-e", "POSTGRES_DB=antifox_qualification",
            "pgvector/pgvector:pg16",
            check=True,
        )
        report["postgres_container_id"] = db.stdout.strip()

        deadline = time.monotonic() + 180
        ready = False
        while time.monotonic() < deadline:
            result = docker(
                "exec", db_name, "pg_isready",
                "-U", "antifox", "-d", "antifox_qualification",
                timeout=30,
            )
            if result.returncode == 0:
                ready = True
                break
            time.sleep(1)
        checks["postgres_ready"] = ready
        if not ready:
            raise RuntimeError("disposable PostgreSQL did not become ready")

        dsn = (
            "postgres://antifox:"
            + password
            + f"@{db_name}:5432/antifox_qualification?sslmode=disable"
        )
        app = docker(
            "run", "-d", "--rm",
            "--name", app_name,
            "--network", network,
            "-e", f"ANTIFOX_PG_DSN={dsn}",
            "-e", "ANTIFOX_CONFIG=/antifox-qualification/missing.json",
            "-p", f"127.0.0.1:{port}:8787",
            "-v", f"{data_dir}:/app/data",
            "-v", f"{args.repo_root.resolve() / 'scripts'}:/opt/antifox/scripts:ro",
            args.image,
            "-addr", ":8787",
            "-data", "/app/data",
            "-proxy", "",
            timeout=120,
            check=True,
        )
        report["app_container_id"] = app.stdout.strip()

        try:
            health = wait_for_health(base_url, args.tag, args.timeout_seconds)
            checks["first_boot_health"] = True
            report["first_health"] = health
        except Exception as exc:
            fail("first_boot_health", str(exc))
            logs = docker("logs", "--tail", "120", app_name, timeout=60)
            report["app_log_tail"] = (logs.stdout + logs.stderr)[-6000:]
            raise

        ui_status, _ = http_get(base_url + "/", timeout=15)
        report["first_ui_status"] = ui_status
        checks["first_boot_ui"] = ui_status == 200
        if not checks["first_boot_ui"]:
            fail("first_boot_ui", f"UI returned HTTP {ui_status}")

        sha = docker("exec", app_name, "sha256sum", "/app/antifox")
        if sha.returncode == 0 and sha.stdout.split():
            report["image"]["binary_sha256"] = sha.stdout.split()[0]
        else:
            fail("runtime_inventory", "could not hash /app/antifox inside container")

        inventory = docker(
            "exec", app_name,
            "python3", "/opt/antifox/scripts/check-runtime.py",
            "--app-dir", "/app",
            "--image-ref", args.image,
            timeout=300,
        )
        report["runtime_inventory_exit_code"] = inventory.returncode
        try:
            parsed = json.loads(inventory.stdout)
            report["runtime_inventory_failures"] = parsed.get("failures") or []
            report["runtime_inventory_tools_missing"] = [
                row.get("name") for row in parsed.get("tools") or []
                if row.get("status") != "present"
                or (row.get("identity_check") or {}).get("status") == "failed"
            ]
        except Exception:
            report["runtime_inventory_output_tail"] = (inventory.stdout + inventory.stderr)[-4000:]
        checks["runtime_inventory"] = inventory.returncode == 0
        if not checks["runtime_inventory"]:
            fail("runtime_inventory", f"check-runtime.py exited {inventory.returncode}")

        docker("restart", app_name, timeout=120, check=True)
        try:
            health = wait_for_health(base_url, args.tag, 180)
            checks["restart_health"] = True
            report["restart_health_payload"] = health
        except Exception as exc:
            fail("restart_health", str(exc))
            logs = docker("logs", "--tail", "120", app_name, timeout=60)
            report["app_log_tail_after_restart"] = (logs.stdout + logs.stderr)[-6000:]

        ui_status, _ = http_get(base_url + "/", timeout=15)
        report["restart_ui_status"] = ui_status
        checks["restart_ui"] = ui_status == 200
        if not checks["restart_ui"]:
            fail("restart_ui", f"UI returned HTTP {ui_status}")
    except Exception as exc:
        failures.append(str(exc).replace(password, "***"))
    finally:
        for name in (app_name, db_name):
            docker("rm", "-f", name, timeout=120)
        docker("network", "rm", network, timeout=120)
        finished = datetime.datetime.now(datetime.timezone.utc)
        report["finished_at"] = finished.isoformat().replace("+00:00", "Z")
        report["duration_seconds"] = round((finished - started).total_seconds(), 3)
        report["result"] = "pass" if not failures and all(checks.values()) else "fail"
        if report["result"] != "pass" and not failures:
            failures.append("one or more container qualification checks failed")
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))

    return 0 if report["result"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
