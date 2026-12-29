#!/usr/bin/env python3
"""Offline integrity, resume, usage, and child cleanup test for the corpus runner."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "scripts/run-c-vul-patch-corpus.py"


def call(command, env, timeout=20):
    return subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, timeout=timeout)


def check_weakness_rules(area):
    """Failures that the workflow can write, and claims that no workflow run can support."""
    spec = importlib.util.spec_from_file_location("runner", RUNNER)
    runner = importlib.util.module_from_spec(spec); spec.loader.exec_module(runner)
    early = ["original-behavior", "reconstruction", "reconstructed-sanitizer-build"]
    patched = early + ["case-reproduction", "source-patch-approval", "patched-sanitizer-build"]
    release = patched + ["sanitizer-security-validation", "hardened-release-build", "binary-hardening-inspection"]
    path = area / "weakness.json"

    def classify(phase, checks, before, after):
        at = runner.PHASES.index(phase)
        path.write_text(json.dumps({
            "schemaVersion": 1, "kind": "mvp-patch-result-v1", "case": "02", "cwe": "CWE-125", "inputSha256": "0" * 64,
            "result": "FAIL", "failurePhase": phase, "failureCode": "validation-failed",
            "phases": {p: "PASS" if i < at else "FAIL" if i == at else "NOT_RUN" for i, p in enumerate(runner.PHASES)},
            "checks": [{"id": c, "status": "PASS"} for c in checks], "networkIsolated": True, "credentialsIsolated": True,
            "weaknessBefore": before, "weaknessAfter": after}))
        return runner.result_evidence(path, "02", "0" * 64, 1)

    for case in (("reproduce", early, "not-seen", "undetermined"), ("reproduce", early, "undetermined", "undetermined"),
                 ("reproduce", early + ["case-reproduction"], "seen", "undetermined"), ("verify", patched, "seen", "seen"),
                 ("verify", release[:-2], "seen", "not-seen"), ("verify", release, "seen", "seen")):
        assert classify(*case)["weaknessBefore"] == case[2] and classify(*case)["reason"] == "validation-failed", case
    for case in (("reproduce", early, "seen", "undetermined"), ("verify", patched[:-1], "seen", "seen"),
                 ("verify", patched, "seen", "not-seen"), ("verify", release[:-2], "seen", "seen"),
                 ("patch", patched[:-1], "seen", "seen")):
        assert classify(*case)["reason"] == "inconsistent evidence", case


def main():
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as temp:
        area = Path(temp); inputs = area / "inputs"; inputs.mkdir()
        for n in ("01", "02"):
            (inputs / f"binary_{n}").write_bytes(f"input-{n}".encode())
        cli_dir = area / "install/bin"; lib_dir = area / "install/lib"
        cli_dir.mkdir(parents=True); lib_dir.mkdir(parents=True)
        cli = cli_dir / "llm_bin_patch"; jar = lib_dir / "app.jar"; jar.write_bytes(b"jar")
        cli.write_text('''#!/usr/bin/env python3
import hashlib,json,os,pathlib,signal,subprocess,sys,time
a=sys.argv; case=a[a.index('--case')+1]; output=pathlib.Path(a[a.index('--output')+1]); inp=pathlib.Path(a[2]); run=os.environ['API_RUN_ID']
if not os.access(inp,os.X_OK): sys.exit(126)
state=pathlib.Path(os.environ['XDG_STATE_HOME'])/'llm_bin_patch'/'usage.jsonl'; state.parent.mkdir(parents=True,exist_ok=True)
with state.open('a') as f: f.write(json.dumps({'runId':run,'workflow':'patch','inputTokens':3,'outputTokens':4,'estimated':False,'model':'192.0.2.20'})+'\\n')
marker=pathlib.Path(os.environ['MARKER']); pidfile=pathlib.Path(os.environ['PIDFILE'])
if case=='02' and not marker.exists():
 marker.write_text('1'); p=subprocess.Popen([sys.executable,'-c','import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(120)']); pidfile.write_text(str(p.pid)); time.sleep(30)
if os.environ.get('MODE')=='timeout': time.sleep(30)
number=case; cwe={'01':'CWE-787','02':'CWE-125'}[number]
e={'schemaVersion':1,'kind':'mvp-patch-result-v1','case':number,'cwe':cwe,'inputSha256':hashlib.sha256(inp.read_bytes()).hexdigest(),'result':'NON_RELEASE','failurePhase':None,'failureCode':'none','phases':dict.fromkeys(('inspect','reconstruct','compile','reproduce','patch','verify'),'PASS'),'checks':[{'id':x,'status':'PASS'} for x in ('original-behavior','reconstruction','reconstructed-sanitizer-build','case-reproduction','source-patch-approval','patched-sanitizer-build','sanitizer-security-validation','hardened-release-build','binary-hardening-inspection','behavior-validation')],'networkIsolated':True,'credentialsIsolated':True,'weaknessBefore':'seen','weaknessAfter':'not-seen'}
if case=='02': e['result']='PASS'
if case=='01': e['checks'][3]['id']='cwe-787-reproduction'
mode=os.environ.get('MODE','')
if mode=='wrong-case': e['case']='03'
if mode=='wrong-digest': e['inputSha256']='0'*64
if mode=='missing-check': e['checks'].pop()
if mode=='extra-check': e['checks'].append({'id':'case-reproduction','status':'FAIL'})
if mode=='unsupported-weakness': e.update(result='FAIL',failurePhase='inspect',failureCode='validation-failed',checks=[],weaknessBefore='not-seen',weaknessAfter='seen',phases=dict.fromkeys(e['phases'],'NOT_RUN')|{'inspect':'FAIL'})
output.joinpath('summary').mkdir(parents=True,exist_ok=True); output.joinpath('summary/result.json').write_text(json.dumps(e))
sys.exit(1 if case=='02' or mode=='unsupported-weakness' else 0)
''', encoding="utf-8"); cli.chmod(0o700)
        out = area / "report"; marker = area / "marker"; pidfile = area / "descendant"
        env = dict(os.environ, BASE_URL="fake-base", API_KEY_FILE="not-opened", MODEL="test-model",
                   REASONING_EFFORT="medium", API_USER_LABEL="test-label", MARKER=str(marker), PIDFILE=str(pidfile))
        for name in ("ACP_HARNESS", "ACP_CONFIG_FILE"): env.pop(name, None)
        cmd = [sys.executable, str(RUNNER), "--cli", str(cli), "--input-dir", str(inputs), "--output-dir", str(out),
               "--programs", "01", "02", "--repeats", "2", "--timeout-seconds", "5"]
        # Settings of a removed route stop the run with one fixed message, before the report folder exists.
        fixed = ("The acp and legacy-openai routes were removed. Remove --harness, ACP_HARNESS and ACP_CONFIG_FILE, "
                 "and set BASE_URL, API_KEY_FILE, MODEL and API_USER_LABEL (optional: REASONING_EFFORT).\n")
        for case, (arguments, settings) in enumerate((
                ([], {"ACP_HARNESS": ""}), ([], {"ACP_CONFIG_FILE": "private-route-value"}),
                (["--harness", "private-route-value"], {}), (["--harness=private-route-value"], {}))):
            obsolete = call(cmd + arguments, dict(env, **settings))
            assert (obsolete.returncode, obsolete.stdout) == (2, ""), f"obsolete case {case}"
            assert obsolete.stderr == fixed and not out.exists(), f"obsolete case {case}"
        first = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        deadline = time.monotonic() + 8
        while not (pidfile.exists() and pidfile.read_text()) and time.monotonic() < deadline: time.sleep(.02)
        assert pidfile.exists(), "interrupted child was not launched"
        child_pid = int(pidfile.read_text()); os.kill(first.pid, signal.SIGTERM); first.wait(timeout=5)
        for _ in range(100):
            try: os.kill(child_pid, 0)
            except ProcessLookupError: break
            time.sleep(.02)
        else: raise AssertionError("descendant survived runner interruption")
        report_path = out / "report.json"; report = json.loads(report_path.read_text())
        rows = {(r['program'],r['repeat']):r for r in report['results']}
        assert len(rows) == 20 and rows[('01',1)]['status'] == 'validated'
        assert rows[('02',1)]['status'] == 'interrupted' and rows[('02',1)]['reason'] is None and len(rows[('02',1)]['attempts']) == 1
        # A resumed run that dies without cleanup must leave a report the next run accepts.
        marker.unlink(); pidfile.unlink()
        second = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        deadline = time.monotonic() + 8
        while not (pidfile.exists() and pidfile.read_text()) and time.monotonic() < deadline: time.sleep(.02)
        group = os.getpgid(int(pidfile.read_text())); second.kill(); second.wait(timeout=5)
        report = json.loads(report_path.read_text()); assert "totals" not in report
        # The orphaned application still holds the lock and may still send requests.
        refused = call(cmd, env); assert refused.returncode == 2 and "already in use" in refused.stderr
        orphan = [r for r in report['results'] if (r['program'], r['repeat']) == ('02', 1)][0]['attempts'][-1]['runId']
        with (out / ".state/llm_bin_patch/usage.jsonl").open("a") as log:
            log.write(json.dumps({"runId": orphan, "workflow": "patch", "inputTokens": 11, "outputTokens": 1}) + "\n")
        os.killpg(group, signal.SIGKILL)
        for _ in range(100):
            try: os.killpg(group, 0)
            except ProcessLookupError: break
            time.sleep(.02)
        resumed = call(cmd, env); assert resumed.returncode == 1 and not resumed.stdout and not resumed.stderr
        report = json.loads(report_path.read_text()); rows = {(r['program'],r['repeat']):r for r in report['results']}
        assert rows[('01',1)]['status'] == 'validated' and len(rows[('01',1)]['attempts']) == 1
        assert rows[('01',2)]['status'] == 'validated' and len(rows[('01',2)]['attempts']) == 1
        assert rows[('02',1)]['status'] == 'failed' and rows[('02',1)]['reason'] == 'inconsistent evidence'
        assert [a['status'] for a in rows[('02',1)]['attempts']] == ['interrupted', 'interrupted', 'failed']
        assert rows[('02',2)]['status'] == 'failed' and len(rows[('02',2)]['attempts']) == 1
        assert report['totals']['denominatorRuns'] == 20
        assert report['totals']['inputTokens'] == 29 and report['totals']['interruptedInputTokens'] == 17
        contents = report_path.read_text()
        assert all(s not in contents + resumed.stdout + resumed.stderr for s in
                   ("fake-base", "not-opened", "test-model", "test-label", "192.0.2.20", str(area)))
        spent = json.loads(report_path.read_text()); spent['results'][0]['attempts'][0]['usage'] = None
        report_path.write_text(json.dumps(spent)); assert call(cmd, env).returncode == 2
        report_path.write_text(contents)
        check_weakness_rules(area)
        duplicate = call([sys.executable, str(RUNNER), "--cli", str(cli), "--input-dir", str(inputs),
                          "--output-dir", str(area / "duplicate"), "--programs", "01", "01"], env)
        assert duplicate.returncode == 2
        changed = dict(env, MODEL="changed-private-model")
        assert call(cmd, changed).returncode == 2
        assert call(cmd, dict(env, BINARY_RUNNER_DIR=str(area))).returncode == 2
        saved = report_path.read_text()
        damaged = json.loads(saved); damaged['results'].pop(); report_path.write_text(json.dumps(damaged))
        assert call(cmd, env).returncode == 2
        promoted = json.loads(saved); promoted.pop('totals')
        row = [r for r in promoted['results'] if r['program'] == '02'][0]
        row.update(status='validated', reason=None); row['attempts'][-1]['status'] = 'validated'
        report_path.write_text(json.dumps(promoted)); assert call(cmd, env).returncode == 2
        report_path.write_text(saved)
        (inputs / "binary_01").write_bytes(b"replaced"); assert call(cmd, env).returncode == 2
        (inputs / "binary_01").write_bytes(b"input-01")
        partial = area / "wrong-case/inputs"; partial.mkdir(parents=True); (partial / "binary_01").write_bytes(b"inp")
        for mode in ("wrong-case", "wrong-digest", "missing-check", "extra-check", "unsupported-weakness"):
            env_mode = dict(env, MODE=mode)
            bad_cmd = [sys.executable, str(RUNNER), "--cli", str(cli), "--input-dir", str(inputs),
                       "--output-dir", str(area / mode), "--programs", "01"]
            bad = call(bad_cmd, env_mode)
            assert bad.returncode == 1
            row = json.loads((area / mode / "report.json").read_text())['results'][0]
            assert row['reason'] == 'inconsistent evidence'
            assert row['inputSha256'] == hashlib.sha256(b"input-01").hexdigest()
        timeout_cmd = [sys.executable, str(RUNNER), "--cli", str(cli), "--input-dir", str(inputs),
                       "--output-dir", str(area / "timeout"), "--programs", "01", "--timeout-seconds", "1"]
        timed = call(timeout_cmd, dict(env, MODE="timeout"))
        assert timed.returncode == 1
        timed_row = json.loads((area / "timeout/report.json").read_text())['results'][0]
        assert timed_row['status'] == 'failed' and timed_row['attempts'][0]['exitCode'] == 'timeout'
        duplicate_input = out / "inputs/binary_01"; duplicate_input.write_bytes(b"changed")
        modified = call(cmd, env)
        assert modified.returncode == 2
    print("offline corpus runner tests passed")


if __name__ == "__main__":
    main()
