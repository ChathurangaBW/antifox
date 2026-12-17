#!/usr/bin/env python3
"""Validate a Linux worker boundary with inert fixtures; no AntiFox task is run.

Requires bubblewrap and the system Python. Run from any directory:
    python3 scripts/verification/check-worker-isolation.py
Add --antifox to compile and test AntiFox's real tool entry points inside the
namespace. Add --antifox-launch to keep the test controller outside and start
each tool child inside its own namespace. Both modes require Go and cached modules.
Use --antifox-native to exercise the fail-closed launcher in AntiFox itself.
Use --antifox-recorder to test the actual recorder against fixed HTTP and HTTPS
fixtures on a private loopback network.
Use --antifox-startup to exercise worker startup with an inert provider.
Use --antifox-worker-recorder to test worker, recorder, and launcher failure
together on the same offline fixture network.

The host test creates two fake engagements and a fake application secret.
Each namespace sees only its own writable engagement directory, the read-only
system runtime, and private temporary, process, and network resources.
"""

import argparse
import http.server
import json
import os
from pathlib import Path
import pty
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request


class FixtureHTTP(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"local fixture")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def deny_file_access(path):
    try:
        Path(path).read_bytes()
    except (FileNotFoundError, PermissionError):
        pass
    else:
        raise RuntimeError(f"unexpected read access: {path}")
    try:
        fd = os.open(path, os.O_WRONLY)
    except (FileNotFoundError, PermissionError):
        return
    os.close(fd)
    raise RuntimeError(f"unexpected write access: {path}")


def session_probe():
    master, slave = pty.openpty()
    try:
        subprocess.run(
            ["/bin/bash", "-c", "test -t 0 && test -t 1 && printf 'pty fixture\\n'"],
            stdin=slave, stdout=slave, stderr=slave, check=True, timeout=3,
        )
        require(b"pty fixture" in os.read(master, 4096), "PTY output was not delivered")
    finally:
        os.close(slave)
        os.close(master)


def stdio_probe():
    # This fixture exercises line-delimited JSON-RPC transport, not an MCP server.
    helper = (
        "import json, sys; m=json.loads(sys.stdin.readline()); "
        "print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':'stdio fixture'}))"
    )
    response = subprocess.run(
        ["/usr/bin/python3", "-I", "-c", helper],
        input='{"jsonrpc":"2.0","id":42,"method":"fixture"}\n',
        text=True, capture_output=True, check=True, timeout=3,
    )
    require(
        json.loads(response.stdout) == {"jsonrpc": "2.0", "id": 42, "result": "stdio fixture"},
        "stdio request and response did not round-trip",
    )


def worker(name, peer_file, secret_file, host_port):
    require(Path("sample.txt").read_text() == f"only {name}", "worker could not read its own fixture")
    for path in (peer_file, secret_file, "peer-link", "secret-link", "/proc/1/root" + secret_file):
        deny_file_access(path)
    require("APP_CANARY_SECRET" not in os.environ, "host secret inherited in environment")
    require(os.statvfs("/usr").f_flag & os.ST_RDONLY, "system runtime must be read-only")
    print(f"{name}: peer and secret access denied (direct path, symlinks, /proc, environment)")

    shell = subprocess.run(
        ["/bin/bash", "-c", "cat sample.txt > result.txt; printf 'stdout'; printf 'stderr' >&2; exit 7"],
        text=True, capture_output=True, timeout=3,
    )
    require(
        (shell.returncode, shell.stdout, shell.stderr) == (7, "stdout", "stderr")
        and Path("result.txt").read_text() == f"only {name}",
        "shell I/O, status, or workspace output was not preserved",
    )
    with open("/tmp/worker-marker", "x") as marker:
        marker.write(name)
    session_probe()
    stdio_probe()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{host_port}", timeout=1):
            raise RuntimeError("worker reached the host-only HTTP fixture")
    except urllib.error.URLError:
        pass
    with http.server.HTTPServer(("127.0.0.1", 0), FixtureHTTP) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}", timeout=2) as response:
                require(response.read() == b"local fixture", "worker-local HTTP failed")
        finally:
            server.shutdown()
            thread.join(timeout=2)
    print(f"{name}: shell stdout/stderr/exit, workspace writes, PTY, stdio JSON-RPC and local HTTP passed")
    print(f"{name}: host-only HTTP fixture unreachable")


def namespace_args(bubblewrap, workspace, destination):
    command = [
        bubblewrap, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib", "/lib",
    ]
    if Path("/lib64").exists():
        command.extend(["--symlink", str(Path("/lib64").resolve()), "/lib64"])
    command.extend([
        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
        "--bind", str(workspace), destination,
        "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", destination,
        "--chdir", destination,
    ])
    return command


def run_launch_fixture(bubblewrap, binary, workspace, peer, secret, name, native, recorder, startup=False):
    # These wrappers exist only for the fixed regression test. No app setting,
    # service environment, or installed interpreter is modified.
    launchers = workspace.parent / (name + "-launchers")
    fixture_env = {
        "WORKER_TEST_ENGAGEMENT": name,
        "WORKER_TEST_PEER": str(peer),
        "WORKER_TEST_SECRET": str(secret),
    }
    if native:
        for filename, value in {
            "fixture-peer-path": str(peer),
            "fixture-secret-path": str(secret),
            "fixture-engagement": name,
        }.items():
            (workspace / filename).write_text(value + "\n")
    else:
        launchers.mkdir()
        command = namespace_args(bubblewrap, workspace, str(workspace))
        for key, value in fixture_env.items():
            command.extend(["--setenv", key, value])
        for executable in ("bash", "python3"):
            launcher = launchers / executable
            launcher.write_text(
                "#!/usr/bin/bash\nexec " + shlex.join(command)
                + ' --setenv TOOL_MESSAGE "${TOOL_MESSAGE:-}" -- '
                + shlex.quote("/usr/bin/" + executable) + ' "$@"\n'
            )
            launcher.chmod(0o700)
    env = {
        **fixture_env,
        "PATH": "/usr/bin:/bin" if native else f"{launchers}:/usr/bin:/bin",
        "TMPDIR": str(workspace),
        "HOME": str(workspace),
        # Ensure the controller does not open the configured live database.
        "ANTIFOX_PG_DSN": "postgres://unused:unused@127.0.0.1:1/unused?sslmode=disable&connect_timeout=1",
        "ANTIFOX_WORKER_BOUNDARY_FIXTURE": "1",
        "WORKER_TEST_WORKSPACE": str(workspace),
        "APP_CANARY_SECRET": "synthetic",
    }
    if native:
        env["ANTIFOX_NATIVE_BOUNDARY_FIXTURE"] = "1"
        env["WORKER_TEST_RECORDER"] = recorder
    else:
        env["WORKER_TEST_LAUNCHERS"] = str(launchers)
    print(f"{name}: testing child launch from an unsandboxed fixture controller", flush=True)
    test = "^TestIsolatedWorkerStartupFixture$" if startup else "^TestWorkerBoundaryFixture$"
    subprocess.run(
        [str(binary), "-test.run", test, "-test.v", "-test.timeout", "25s"],
        cwd=workspace, env=env, check=True, timeout=35,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--antifox", action="store_true", help="run the AntiFox tool regression test in each namespace")
    mode.add_argument("--antifox-launch", action="store_true", help="sandbox each child of the AntiFox tool regression test")
    mode.add_argument("--antifox-native", action="store_true", help="test AntiFox's built-in child boundary")
    mode.add_argument("--antifox-recorder", action="store_true", help="run the recorder in an offline fixture network")
    mode.add_argument("--antifox-startup", action="store_true", help="run normal worker startup with an inert provider")
    mode.add_argument("--antifox-worker-recorder", action="store_true", help="run the inert worker and recorder together")
    parser.add_argument("--race", action="store_true", help="compile the opt-in AntiFox fixture with Go's race detector")
    args = parser.parse_args()
    bubblewrap = shutil.which("bwrap")
    require(bubblewrap, "bubblewrap is required")
    work_root = Path("/tmp/opencode")
    with tempfile.TemporaryDirectory(prefix="worker-isolation-", dir=work_root if work_root.is_dir() else None) as path:
        root = Path(path)
        test_binary = root / "server.test"
        recorder_fixture = args.antifox_recorder or args.antifox_worker_recorder
        if args.antifox or args.antifox_launch or args.antifox_native or recorder_fixture or args.antifox_startup:
            repository = Path(__file__).resolve().parents[2]
            subprocess.run(
                ["go", "test", *(["-race"] if args.race else []),
                 "-tags", "workerisolationfixture", "-c", "-o", str(test_binary), "./server"],
                cwd=repository, env={**os.environ, "CGO_ENABLED": "1" if args.race else "0", "GOPROXY": "off"},
                check=True, timeout=120,
            )
        secret = root / "app-secret"
        secret.write_text("synthetic secret")
        if recorder_fixture:
            hosts = root / "fixture-hosts"
            hosts.write_text("127.0.0.1 localhost recorder-fixture.test\n")
        if args.antifox_worker_recorder:
            launcher = root / "fixture-launcher"
            launcher.write_text(
                '#!/bin/bash\n'
                'set -eu\n'
                'test ! -e /tmp/recorder-fixture-launcher-disabled || exit 97\n'
                'test "$1" = --unshare-all\n'
                'shift\n'
                'exec /fixture-bwrap --unshare-all --share-net "$@"\n'
            )
            launcher.chmod(0o700)
        workspaces = {name: root / name for name in ("engagement-a", "engagement-b")}
        for name, workspace in workspaces.items():
            workspace.mkdir(mode=0o700)
            (workspace / "sample.txt").write_text(f"only {name}")
        with http.server.HTTPServer(("127.0.0.1", 0), FixtureHTTP) as host:
            thread = threading.Thread(target=host.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{host.server_port}", timeout=2) as response:
                    require(response.read() == b"local fixture", "host HTTP fixture did not start")
                for name, workspace in workspaces.items():
                    peer = next(current for current in workspaces.values() if current != workspace) / "sample.txt"
                    (workspace / "peer-link").symlink_to(peer)
                    (workspace / "secret-link").symlink_to(secret)
                    require(
                        peer.read_text().startswith("only ")
                        and (workspace / "peer-link").read_text() == peer.read_text()
                        and (workspace / "secret-link").read_text() == "synthetic secret",
                        "host canaries are not readable outside the worker",
                    )
                    if args.antifox_launch or args.antifox_native or args.antifox_startup:
                        run_launch_fixture(
                            bubblewrap, test_binary, workspace, peer, secret, name,
                            args.antifox_native or args.antifox_startup, f"http://127.0.0.1:{host.server_port}",
                            startup=args.antifox_startup,
                        )
                        if args.antifox_startup:
                            require((workspace / "startup-result.txt").read_text() == "fixture", "worker startup output missing")
                            continue
                        require((workspace / "shell-result.txt").read_text() == "worker-file", "shell output missing")
                        require((workspace / "python-result.txt").read_text() == "fixture", "script output missing")
                        continue
                    command = namespace_args(bubblewrap, workspace, "/work")
                    if recorder_fixture:
                        if args.antifox_worker_recorder:
                            # These mounts affect the disposable controller only.
                            # Each child may see /usr, its own workspace and the
                            # fixture's loopback network, but not these canaries.
                            command.extend([
                                "--ro-bind", str(launcher), "/usr/bin/bwrap",
                                "--ro-bind", bubblewrap, "/fixture-bwrap",
                                "--ro-bind", str(peer), "/fixture-peer",
                                "--ro-bind", str(secret), "/fixture-secret",
                                "--setenv", "ANTIFOX_WORKER_RECORDER_FIXTURE", "1",
                                "--setenv", "WORKER_TEST_ENGAGEMENT", name,
                                "--setenv", "APP_CANARY_SECRET", "synthetic",
                            ])
                        command.extend([
                            "--ro-bind", str(hosts), "/etc/hosts",
                            "--ro-bind", str(test_binary), "/server.test",
                            "--setenv", "ANTIFOX_ISOLATED_RECORDER_FIXTURE", "1",
                            "--", "/server.test", "-test.run", "^TestIsolatedRecorderFixture$",
                            "-test.v", "-test.timeout", "25s",
                        ])
                        print(f"{name}: testing AntiFox's recorder on private loopback", flush=True)
                    elif args.antifox:
                        command.extend([
                            "--ro-bind", str(test_binary), "/server.test",
                            "--setenv", "ANTIFOX_WORKER_BOUNDARY_FIXTURE", "1",
                            "--setenv", "WORKER_TEST_ENGAGEMENT", name,
                            "--setenv", "WORKER_TEST_PEER", str(peer),
                            "--setenv", "WORKER_TEST_SECRET", str(secret),
                            "--", "/server.test", "-test.run", "^TestWorkerBoundaryFixture$",
                            "-test.v", "-test.timeout", "25s",
                        ])
                        print(f"{name}: testing the AntiFox executors", flush=True)
                    else:
                        command.extend([
                            "--ro-bind", str(Path(__file__).resolve()), "/probe.py",
                            "--", "/usr/bin/python3", "-I", "/probe.py", "--fixture",
                            name, str(peer), str(secret), str(host.server_port),
                        ])
                    subprocess.run(command, env={**os.environ, "APP_CANARY_SECRET": "synthetic"}, check=True, timeout=35)
                    if recorder_fixture:
                        continue
                    if args.antifox:
                        require((workspace / "shell-result.txt").read_text() == "worker-file", "shell output missing")
                        require((workspace / "python-result.txt").read_text() == "fixture", "script output missing")
                    else:
                        require((workspace / "result.txt").read_text() == f"only {name}", "worker output missing")
            finally:
                host.shutdown()
                thread.join(timeout=2)
        require(secret.read_text() == "synthetic secret", "host canary was modified")
        for name, workspace in workspaces.items():
            require((workspace / "sample.txt").read_text() == f"only {name}", "engagement canary was modified")
    if args.antifox_worker_recorder:
        result = "AntiFox worker-to-recorder tests"
    elif args.antifox_startup:
        result = "AntiFox worker startup tests"
    elif args.antifox_recorder:
        result = "AntiFox private-loopback recorder tests"
    elif args.antifox_native:
        result = "AntiFox built-in child boundary tests"
    elif args.antifox_launch:
        result = "AntiFox child launch tests"
    else:
        result = "AntiFox executor tests" if args.antifox else "inert workers"
    print(f"PASS: {result} in two isolated engagements; no assessment or live configuration change")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fixture"]:
        worker(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))
    else:
        main()
