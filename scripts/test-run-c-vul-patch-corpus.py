#!/usr/bin/env python3
"""Offline restart and redaction test for run-c-vul-patch-corpus.py."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "scripts/run-c-vul-patch-corpus.py"


class FakeApi(BaseHTTPRequestHandler):
    requests = 0

    def do_POST(self):
        type(self).requests += 1
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_args):
        pass


def main():
    FakeApi.requests = 0
    server = HTTPServer(("127.0.0.1", 0), FakeApi)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    try:
        (ROOT / "build").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as temporary:
            area = Path(temporary)
            inputs = area / "inputs"
            inputs.mkdir()
            for number in ("01", "02"):
                (inputs / f"binary_{number}").write_bytes(f"fixture-{number}".encode())
            cli = area / "fake-cli.py"
            cli.write_text("""#!/usr/bin/env python3
import os, pathlib, sys, time, urllib.request
args = sys.argv[1:]
case = args[args.index('--case') + 1]
out = pathlib.Path(args[args.index('--output') + 1])
request = urllib.request.Request(os.environ['BASE_URL'], data=b'{}', method='POST')
urllib.request.urlopen(request, timeout=2).read()
if case == '02' and not pathlib.Path(os.environ['RETRY_MARKER']).exists():
    pathlib.Path(os.environ['RETRY_MARKER']).write_text(str(os.getpid()))
    time.sleep(30)
summary = out / 'summary' / 'SUMMARY.md'
summary.parent.mkdir(parents=True, exist_ok=True)
status = 'PASS' if case == '01' else 'FAIL'
post = 'PASS' if case == '01' else 'FAIL'
summary.write_text(f'''- Result: {status}
- Execution isolation: networkIsolated=true; credentialsIsolated=true
| reconstructed sanitizer build | PASS | fixture |
| CWE-787 reproduction | PASS | fixture |
| case-specific reproduction | PASS | fixture |
| patched sanitizer build | {post} | fixture |
| hardened release build | {post} | fixture |
| sanitizer security validation | {post} | fixture |
| behavior validation | {post} | fixture |
''')
sys.exit(0 if case == '01' else 2)
""", encoding="utf-8")
            cli.chmod(0o700)
            output = area / "report"
            marker = area / "retry-marker"
            command = [sys.executable, str(RUNNER), "--cli", str(cli), "--input-dir", str(inputs),
                       "--output-dir", str(output), "--programs", "01", "02", "--harness", "legacy-openai"]
            env = dict(os.environ, BASE_URL=f"http://127.0.0.1:{server.server_port}/", RETRY_MARKER=str(marker))
            interrupted = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, start_new_session=True)
            deadline = time.monotonic() + 8
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert marker.exists(), "second program did not reach the interruption point"
            child_pid = int(marker.read_text())
            os.kill(interrupted.pid, signal.SIGTERM)
            interrupted.wait(timeout=3)
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

            resumed = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, timeout=10)
            assert resumed.returncode == 1, "failed second program must keep the corpus run failed"
            report = json.loads((output / "report.json").read_text(encoding="utf-8"))
            rows = {(row["program"], row["repeat"]): row for row in report["results"]}
            assert rows[("01", 1)]["exitCode"] == 0 and rows[("01", 1)]["result"] == "PASS"
            assert rows[("02", 1)]["exitCode"] == 2 and rows[("02", 1)]["result"] == "FAIL"
            assert rows[("02", 1)]["status"] == "failed"
            assert rows[("01", 1)]["weaknessBeforePatch"] == "weakness still there"
            assert rows[("01", 1)]["weaknessAfterPatch"] == "weakness already gone"
            assert rows[("01", 1)]["sandbox"] == {"networkIsolated": True, "credentialsIsolated": True}
            assert rows[("01", 1)]["build"]["compilerOptions"] == "not available"
            assert all(rows[(n, 1)]["tokens"] == "not available" for n in ("01", "02"))
            assert rows[("03", 1)]["status"] == "not run"
            assert report["totals"]["requestedRuns"] == 2
            assert report["totals"]["denominatorRuns"] == 10
            assert report["totals"]["notRunFailedOrRefused"] == 9
            assert FakeApi.requests == 3, "resume repeated the finished first program"
            assert not resumed.stdout and not resumed.stderr, "runner emitted application output"
        print("offline corpus runner interruption and resume test passed")
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)


if __name__ == "__main__":
    main()
