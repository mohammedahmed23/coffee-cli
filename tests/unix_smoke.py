"""Run with python3 tests/unix_smoke.py target/release/coffee [--ai]."""

import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

BINARY = Path(sys.argv[1]).resolve()
REPO = Path(__file__).resolve().parents[1]


def interact(args, prompt, answer, expected):
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([BINARY, *args], stdin=slave, stdout=slave, stderr=slave) as proc:
            try:
                output = b""
                while prompt not in output:
                    assert select.select([master], [], [], 5)[0], output
                    output += os.read(master, 65536)
                assert b"\x1b" not in output
                os.write(master, answer)
                assert proc.wait(timeout=5) == expected, (proc.returncode, output)
            finally:
                if proc.poll() is None:
                    proc.terminate()
    finally:
        os.close(master)
        os.close(slave)


def verify_terminal():
    fixture = Path("fixture")
    fixture.write_text(
        f"#!{sys.executable}\n"
        "import json, sys, os, signal\n"
        "with open('seen', 'w') as out:\n"
        "    json.dump([sys.argv[1:], os.getenv('LABEL')], out)\n"
        "if sys.argv[1] == 'signal': os.kill(os.getpid(), signal.SIGTERM)\n"
        "sys.exit(37)\n"
    )
    fixture.chmod(0o700)
    interact([], b"coffee> ", b"pwd\nexit\n", 0)
    command = r"""LABEL='a b' ./fixture demo '' "" x\ y '$(echo)'"""
    interact(["run", command], b"[y/N]", b"\n", 1)
    assert not Path("seen").exists()
    interact(["run", command], b"[y/N]", b"yes\n", 37)
    assert json.loads(Path("seen").read_text()) == [["demo", "", "", "x y", "$(echo)"], "a b"]
    interact(["run", "./fixture signal"], b"[y/N]", b"yes\n", 143)
    config = Path(os.environ["COFFEE_CONFIG_PATH"])
    for enabled, flag in [(False, True), (True, False), (True, True)]:
        config.write_text(f"[execution]\nallow_shell_compound = {str(enabled).lower()}\n")
        args = ["run", *(["--allow-shell"] if flag else []), "echo demo | cat"]
        if enabled and flag:
            interact(args, b"[y/N]", b"yes\n", 0)
        else:
            proc = subprocess.run([BINARY, *args], capture_output=True, timeout=5, check=False)
            assert proc.returncode == 1 and b"compound" in proc.stderr
    config.write_text("")


def verify_paste_safety():
    # 1. Multi-line paste containing `exit` followed by a malicious trailing line must
    #    discard the trailing line via tcflush so the parent shell NEVER reads it.
    master, slave = pty.openpty()
    try:
        helper = (
            "import os, select, subprocess, sys\n"
            "rc = subprocess.call([sys.argv[1]])\n"
            "if rc != 0:\n"
            "    sys.exit(rc)\n"
            "r, _, _ = select.select([0], [], [], 0.3)\n"
            "if r:\n"
            "    data = os.read(0, 4096)\n"
            "    if data:\n"
            "        sys.stdout.write(f'LEAK:{data!r}\\n')\n"
            "        sys.stdout.flush()\n"
            "        sys.exit(99)\n"
            "sys.stdout.write('FLUSHED_CLEAN\\n')\n"
            "sys.stdout.flush()\n"
        )
        with subprocess.Popen(
            [sys.executable, "-c", helper, str(BINARY)],
            stdin=slave,
            stdout=slave,
            stderr=slave,
        ) as proc:
            try:
                out = b""
                while b"coffee> " not in out:
                    assert select.select([master], [], [], 5)[0], out
                    out += os.read(master, 65536)
                os.write(master, b"ls -la\nexit\necho THIS-RAN-IN-YOUR-SHELL\n")
                while proc.poll() is None:
                    if select.select([master], [], [], 0.2)[0]:
                        out += os.read(master, 65536)
                while select.select([master], [], [], 0.1)[0]:
                    chunk = os.read(master, 65536)
                    if not chunk:
                        break
                    out += chunk
                assert proc.returncode == 0, (proc.returncode, out)
                assert b"FLUSHED_CLEAN" in out, out
                assert b"LEAK:" not in out, out
            finally:
                if proc.poll() is None:
                    proc.terminate()
    finally:
        os.close(master)
        os.close(slave)

    # 2. Bracketed paste (TERM=xterm-256color): an `exit` line inside a pasted block
    #    must be analyzed as input rather than terminating Coffee.
    master, slave = pty.openpty()
    try:
        env = dict(os.environ, TERM="xterm-256color")
        with subprocess.Popen(
            [BINARY], stdin=slave, stdout=slave, stderr=slave, env=env
        ) as proc:
            try:
                out = b""
                while b"coffee> " not in out:
                    assert select.select([master], [], [], 5)[0], out
                    out += os.read(master, 65536)
                assert b"\x1b[?2004h" in out, out
                os.write(master, b"\x1b[200~ls -la\nexit\necho STAY\x1b[201~")
                # Wait for second prompt proving Coffee did NOT exit on pasted `exit`.
                while out.count(b"coffee> ") < 2:
                    assert select.select([master], [], [], 5)[0], out
                    out += os.read(master, 65536)
                assert proc.poll() is None, out
                os.write(master, b"exit\n")
                assert proc.wait(timeout=5) == 0
            finally:
                if proc.poll() is None:
                    proc.terminate()
    finally:
        os.close(master)
        os.close(slave)

    # 3. Long pasted line (> 4,095 bytes) must NOT be silently truncated by Linux
    #    canonical line buffering; trailing `&& rm -rf /` must still be flagged CRITICAL.
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([BINARY], stdin=slave, stdout=slave, stderr=slave) as proc:
            try:
                out = b""
                while b"coffee> " not in out:
                    assert select.select([master], [], [], 5)[0], out
                    out += os.read(master, 65536)
                payload = b"echo ok " + (b" " * 4980) + b"&& rm -rf /\n"
                os.write(master, payload)
                while out.count(b"coffee> ") < 2:
                    assert select.select([master], [], [], 5)[0], out
                    out += os.read(master, 65536)
                assert b"CRITICAL" in out, out[-1000:]
                os.write(master, b"exit\n")
                assert proc.wait(timeout=5) == 0
            finally:
                if proc.poll() is None:
                    proc.terminate()
    finally:
        os.close(master)
        os.close(slave)


def verify_release_labels():
    workflow = (REPO / ".github/workflows/release.yml").read_text()
    step = workflow.split("name: Determine release tag")[1].split("run: |\n")[1].split("\n\n")[0]
    for tag, valid in [("v1.2.3", True), ("v1.example.3", False), ("v1.2.3\nextra", False)]:
        env = dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch", REQUESTED_TAG=tag,
                   GITHUB_REF_NAME="main", GITHUB_OUTPUT="output")
        result = subprocess.run(["bash", "-c", step], env=env, timeout=5, check=False)
        assert (result.returncode == 0) == valid
    assert Path("output").read_text() == "tag=v1.2.3\n"


def verify_transport():
    calls = []

    class Redirect(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(self.path)
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(307)
            self.send_header("Location", "/second")
            self.end_headers()

        do_GET = do_POST

    def invoke(*args):
        return subprocess.check_output([BINARY, *args], timeout=6, stderr=subprocess.STDOUT)

    with HTTPServer(("127.0.0.1", 0), Redirect) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{server.server_port}/mock"
            invoke("ai", "configure", "--provider", "ollama", "--endpoint", endpoint)
            invoke("explain", "pwd")
            invoke("ai", "enable", "--yes")
            invoke("check", "pwd")
            invoke("--no-ai", "pwd")
            assert not calls
            result = json.loads(invoke("explain", "--json", "pwd"))
            assert result["risk"]["overall"] == "INFO"
            assert calls == (["/mock"] if "--ai" in sys.argv else [])
            assert result["ai"]["fallback_reason"]
        finally:
            server.shutdown()
            thread.join()


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    os.environ.clear()
    os.environ.update(HOME=work, PATH="/usr/bin:/bin", NO_COLOR="1",
                      COFFEE_CONFIG_PATH=str(Path(work) / "config.toml"))
    verify_terminal()
    verify_paste_safety()
    verify_release_labels()
    verify_transport()
    os.chdir(REPO)
print("Unix smoke tests passed")
