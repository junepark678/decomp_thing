#!/usr/bin/env python3
"""Offline restart and real-summary-format test for the c-vul corpus runner."""

import hashlib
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
FIXTURES = ROOT / "src/test/resources/mvp-patch-corpus-summary"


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
            for number in ("01", "02", "03", "04", "05"):
                (inputs / f"binary_{number}").write_bytes(f"fixture-{number}".encode())
            install = area / "install"
            cli_dir = install / "bin"
            lib_dir = install / "lib"
            cli_dir.mkdir(parents=True)
            lib_dir.mkdir()
            cli = cli_dir / "llm_bin_patch"
            main_jar = lib_dir / "llm-bin-patch-fixture.jar"
            main_jar.write_bytes(b"fake-main-jar")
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
fixture = {'01': 'validated.md', '02': 'reproduce-failed.md',
           '03': 'verify-failed.md', '04': 'short.md', '05': 'refused.md'}[case]
summary = out / 'summary' / 'SUMMARY.md'
summary.parent.mkdir(parents=True, exist_ok=True)
summary.write_text((pathlib.Path(os.environ['FIXTURE_DIR']) / fixture).read_text())
sys.exit(0 if case == '01' else 1)
""", encoding="utf-8")
            cli.chmod(0o700)
            output = area / "report"
            marker = area / "retry-marker"
            command = [sys.executable, str(RUNNER), "--cli", str(cli), "--input-dir", str(inputs),
                       "--output-dir", str(output), "--programs", "01", "02", "03", "04", "05",
                       "--harness", "legacy-openai"]
            env = dict(os.environ, BASE_URL=f"http://127.0.0.1:{server.server_port}/",
                       RETRY_MARKER=str(marker), FIXTURE_DIR=str(FIXTURES),
                       MODEL="fixture-model", REASONING_EFFORT="medium")
            interrupted = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, start_new_session=True)
            deadline = time.monotonic() + 8
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert marker.exists(), "second program did not reach the interruption point"
            child_pid = int(marker.read_text())
            os.kill(interrupted.pid, signal.SIGTERM)
            interrupted.wait(timeout=3)
            interrupted_report = json.loads((output / "report.json").read_text(encoding="utf-8"))
            assert interrupted_report["totals"]["finishedRuns"] == 1
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

            resumed = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, timeout=10)
            assert resumed.returncode == 1, "requested failed cases must keep the run failed"
            report_path = output / "report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            rows = {(row["program"], row["repeat"]): row for row in report["results"]}
            assert rows[("01", 1)]["result"] == "NON_RELEASE"
            assert rows[("01", 1)]["validated"] is True and rows[("01", 1)]["published"] is False
            assert rows[("01", 1)]["status"] == "validated"
            assert rows[("01", 1)]["weaknessBeforePatch"] == "seen"
            assert rows[("01", 1)]["weaknessAfterPatch"] == "not seen"
            assert rows[("01", 1)]["behaviorChecks"]["behaviorValidation"] == "PASS"
            assert rows[("02", 1)]["weaknessBeforePatch"] == "not seen"
            assert rows[("03", 1)]["weaknessAfterPatch"] == "security check failed"
            assert rows[("04", 1)]["result"] == "UNAVAILABLE" and rows[("04", 1)]["status"] == "failed"
            assert rows[("04", 1)]["weaknessBeforePatch"] == "could not be checked"
            assert rows[("05", 1)]["status"] == "refused"
            assert all(rows[(n, 1)]["tokens"] == "not available" for n in ("01", "02", "03", "04", "05"))
            assert rows[("01", 1)]["sandbox"] == {"networkIsolated": True, "credentialsIsolated": True}
            assert rows[("04", 1)]["sandbox"] == "not available"
            assert report["configuration"]["model"] == "fixture-model"
            assert report["configuration"]["reasoningEffort"] == "medium"
            assert report["configuration"]["launcherSha256"] == hashlib.sha256(cli.read_bytes()).hexdigest()
            assert report["configuration"]["mainJarSha256"] == hashlib.sha256(main_jar.read_bytes()).hexdigest()
            assert report["totals"]["requestedRuns"] == 5
            assert report["totals"]["denominatorRuns"] == 10
            assert report["totals"]["validatedRuns"] == 1
            assert report["totals"]["publishedRuns"] == 0
            assert report["totals"]["validatedWithWeaknessPresentBeforePatch"] == 1
            assert report["totals"]["notRunFailedOrRefused"] == 9
            assert FakeApi.requests == 6, "resume repeated the finished first program"
            text = report_path.read_text(encoding="utf-8")
            assert "127.0.0.1" not in text and "BASE_URL" not in text and "API_KEY_FILE" not in text
            assert not resumed.stdout and not resumed.stderr, "runner emitted application output"

            changed_model = dict(env, MODEL="different-model")
            rejected = subprocess.run(command, cwd=ROOT, env=changed_model, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True, timeout=5)
            assert rejected.returncode == 2, "resume must reject a changed model identity"
            assert "different-model" not in rejected.stdout + rejected.stderr
        print("offline corpus runner interruption, summary formats, and resume test passed")
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)


if __name__ == "__main__":
    main()
