#!/usr/bin/env python3
"""Run the pinned C vulnerability corpus with resumable, redacted evidence."""

import argparse
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
CASES = dict(zip((f"{i:02}" for i in range(1, 11)),
                 ("CWE-787", "CWE-125", "CWE-416", "CWE-415", "CWE-134", "CWE-190", "CWE-476", "CWE-908", "CWE-401", "CWE-78")))
PHASES = ("inspect", "reconstruct", "compile", "reproduce", "patch", "verify")
CHECKS = {"original-behavior", "reconstruction", "reconstructed-sanitizer-build", "case-reproduction",
          "source-patch-approval", "patched-sanitizer-build", "sanitizer-security-validation",
          "hardened-release-build", "binary-hardening-inspection", "behavior-validation"}
FAILURE_CODES = {"none", "validation-failed", "agent-stop-refused", "agent-stop-no-changes",
                 "agent-stop-limit-exhausted", "agent-stop-cancelled",
                 "agent-failure-timeout", "agent-failure-resource-exhausted", "agent-failure-process-crash"}
FAILURE_CODES |= {"agent-failure-" + c for c in ("invalid-request", "configuration", "authentication", "authorization",
                 "unavailable", "transport", "protocol", "workspace-violation", "internal")}
FAILURE_CODES |= {"missing-acp-receipt", "incomplete-acp-receipt", "change-digest-mismatch", "change-size-mismatch",
                  "invalid-change-count", "invalid-change-kind", "response-content-budget", "unauthorized-change",
                  "unchanged-target", "deleted-target", "unexpected-staging-files"}
INTERRUPTED = False


def on_signal(_signum, _frame):
    global INTERRUPTED
    INTERRUPTED = True


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def atomic_json(path, data):
    tmp = path.with_name("." + path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(data, stream, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)


def usage_for(state_home, run_id):
    counts = {"requests": 0, "inputTokens": 0, "outputTokens": 0, "estimatedRequests": 0,
              "requestsWithUnknownUsage": 0, "unknownCounts": 0}
    model = None
    path = state_home / "llm_bin_patch" / "usage.jsonl"
    if path.is_symlink():
        return None
    try:
        with path.open("rb") as stream:
            for raw in stream:
                try:
                    item = json.loads(raw)
                except (ValueError, UnicodeDecodeError):
                    continue
                if not isinstance(item, dict) or item.get("runId") != run_id or item.get("workflow") != "patch":
                    continue
                if model is None and isinstance(item.get("model"), str):
                    model = item["model"]
                counts["requests"] += 1
                unknown = False
                for name, target in (("inputTokens", "inputTokens"), ("outputTokens", "outputTokens")):
                    value = item.get(name)
                    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                        counts[target] += value
                    else:
                        unknown = True
                        counts["unknownCounts"] += 1
                counts["estimatedRequests"] += item.get("estimated") is True
                counts["requestsWithUnknownUsage"] += unknown
    except OSError:
        return None
    if model is not None:
        counts["model"] = model
    return counts if counts["requests"] else None


def result_evidence(path, number, input_hash, exit_code):
    expected = {"schemaVersion", "kind", "case", "cwe", "inputSha256", "result", "failurePhase", "failureCode",
                "phases", "checks", "networkIsolated", "credentialsIsolated", "weaknessBefore", "weaknessAfter"}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if type(value) is not dict or set(value) != expected:
            raise ValueError()
        if (type(value["schemaVersion"]) is not int or value["schemaVersion"] != 1 or
                value["kind"] != "mvp-patch-result-v1" or value["case"] != number or
                value["cwe"] != CASES[number] or value["inputSha256"] != input_hash or
                value["result"] not in ("PASS", "NON_RELEASE", "FAIL") or
                value["failureCode"] not in FAILURE_CODES or
                (value["failurePhase"] is not None and value["failurePhase"] not in PHASES) or
                type(value["networkIsolated"]) is not bool or type(value["credentialsIsolated"]) is not bool or
                value["weaknessBefore"] not in ("seen", "not-seen", "undetermined") or
                value["weaknessAfter"] not in ("seen", "not-seen", "undetermined")):
            raise ValueError()
        if type(value["phases"]) is not dict or set(value["phases"]) != set(PHASES) or any(
                type(s) is not str or s not in ("PASS", "FAIL", "RUNNING", "NOT_RUN") for s in value["phases"].values()):
            raise ValueError()
        checks = value["checks"]
        if type(checks) is not list:
            raise ValueError()
        found = {}
        for check in checks:
            if type(check) is not dict or set(check) != {"id", "status"} or check["id"] not in CHECKS | {"cwe-787-reproduction"} or check["status"] not in ("PASS", "FAIL", "RUNNING", "NOT_RUN") or check["id"] in found:
                raise ValueError()
            found[check["id"]] = check["status"]
        if ((value["result"] in ("PASS", "NON_RELEASE") and (value["failurePhase"] is not None or value["failureCode"] != "none")) or
                (value["result"] == "FAIL" and (value["failurePhase"] is None or
                 value["phases"][value["failurePhase"]] != "FAIL" or value["failureCode"] == "none")) or
                (value["phases"]["reproduce"] == "PASS" and value["weaknessBefore"] != "seen") or
                (value["weaknessBefore"] == "seen" and value["phases"]["reproduce"] != "PASS") or
                (value["weaknessAfter"] == "not-seen" and found.get("sanitizer-security-validation") != "PASS") or
                (value["weaknessAfter"] == "seen" and found.get("sanitizer-security-validation") == "PASS")):
            raise ValueError()
        required = CHECKS - {"case-reproduction"}
        required.add("cwe-787-reproduction" if number == "01" else "case-reproduction")
        phases_pass = all(value["phases"][p] == "PASS" for p in PHASES)
        checks_pass = all(found.get(c) == "PASS" for c in required)
        contradictory = ((exit_code == 0) != (value["result"] in ("PASS", "NON_RELEASE")) or
                         (value["result"] in ("PASS", "NON_RELEASE") and
                          (not phases_pass or not checks_pass or not value["networkIsolated"] or
                           not value["credentialsIsolated"] or value["weaknessBefore"] != "seen" or
                           value["weaknessAfter"] != "not-seen")))
        valid = (not contradictory and exit_code == 0 and value["result"] in ("PASS", "NON_RELEASE") and
                 phases_pass and checks_pass and value["networkIsolated"] and value["credentialsIsolated"] and
                 value["weaknessBefore"] == "seen" and value["weaknessAfter"] == "not-seen")
        refused = value["failureCode"] == "agent-stop-refused" and exit_code != 0
        return {"status": "validated" if valid else "refused" if refused else "failed",
                "reason": None if valid or refused else "inconsistent evidence" if contradictory else value["failureCode"], "result": value["result"],
                "weaknessBefore": value["weaknessBefore"], "weaknessAfter": value["weaknessAfter"],
                "phases": value["phases"], "checks": found, "networkIsolated": value["networkIsolated"],
                "credentialsIsolated": value["credentialsIsolated"], "failureCode": value["failureCode"]}
    except (OSError, UnicodeDecodeError, ValueError, TypeError, KeyError):
        return {"status": "failed", "reason": "inconsistent evidence", "failureCode": "validation-failed"}


def config_hash(args, cli, jars, salt):
    obj = {"harness": args.harness, "baseUrl": os.environ.get("BASE_URL", ""),
           "model": os.environ.get("MODEL", ""), "reasoningEffort": os.environ.get("REASONING_EFFORT", ""),
           "apiUserLabel": os.environ.get("API_USER_LABEL", ""), "timeout": args.timeout_seconds,
           "launcher": sha256(cli), "jars": {p.name: sha256(p) for p in sorted(jars)}, "salt": salt}
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def valid_report(report, repeats, selected, inputs, config):
    if (type(report) is not dict or not {"schemaVersion", "salt", "configurationSha256", "repeats", "selectedPrograms", "inputs", "results"}.issubset(report) or
            set(report) - {"schemaVersion", "salt", "configurationSha256", "repeats", "selectedPrograms", "inputs", "results", "totals"} or
            report.get("schemaVersion") != 1 or report.get("repeats") != repeats or report.get("selectedPrograms") != selected or report.get("inputs") != inputs or report.get("configurationSha256") != config):
        return False
    rows = report.get("results")
    if type(rows) is not list or len(rows) != 10 * repeats:
        return False
    keys = set()
    run_ids = set()
    for row in rows:
        allowed = {"program", "cwe", "repeat", "status", "reason", "attempts", "result", "weaknessBefore", "weaknessAfter", "phases", "checks", "networkIsolated", "credentialsIsolated", "failureCode", "model", "inputSha256"}
        if (type(row) is not dict or set(row) - allowed or not {"program", "cwe", "repeat", "status", "attempts"}.issubset(row) or
                row.get("program") not in CASES or row.get("cwe") != CASES[row["program"]] or type(row.get("repeat")) is not int or
                not 1 <= row["repeat"] <= repeats or (row["program"], row["repeat"]) in keys or
                row.get("status") not in ("validated", "failed", "refused", "interrupted", "not run") or type(row.get("attempts")) is not list):
            return False
        if "inputSha256" in row and (row["program"] not in inputs or row["inputSha256"] != inputs[row["program"]]):
            return False
        if row["status"] == "not run" and row.get("reason") not in ("not selected", "input missing", "not reached"):
            return False
        if row["status"] == "not run" and row["attempts"]:
            return False
        if row["status"] != "not run" and not row["attempts"]:
            return False
        if ("result" in row and row["result"] not in ("PASS", "NON_RELEASE", "FAIL")) or (
                "failureCode" in row and row["failureCode"] not in FAILURE_CODES) or (
                "weaknessBefore" in row and row["weaknessBefore"] not in ("seen", "not-seen", "undetermined")) or (
                "weaknessAfter" in row and row["weaknessAfter"] not in ("seen", "not-seen", "undetermined")):
            return False
        if "phases" in row and (type(row["phases"]) is not dict or set(row["phases"]) != set(PHASES) or
                any(s not in ("PASS", "FAIL", "RUNNING", "NOT_RUN") for s in row["phases"].values())):
            return False
        if "checks" in row and (type(row["checks"]) is not dict or
                any(k not in CHECKS | {"cwe-787-reproduction"} or v not in ("PASS", "FAIL", "RUNNING", "NOT_RUN") for k, v in row["checks"].items())):
            return False
        if any(k in row and type(row[k]) is not bool for k in ("networkIsolated", "credentialsIsolated")):
            return False
        if "model" in row and type(row["model"]) is not str:
            return False
        for index, attempt in enumerate(row["attempts"], 1):
            if (type(attempt) is not dict or set(attempt) != {"runId", "number", "status", "exitCode", "started", "elapsedSeconds", "usage"} or
                    type(attempt["runId"]) is not str or not re.fullmatch(r"patch-[0-9a-f]{32}", attempt["runId"]) or
                    attempt["runId"] in run_ids or type(attempt["number"]) is not int or attempt["number"] != index or
                    attempt["status"] not in ("running", "validated", "failed", "refused", "interrupted") or
                    (attempt["exitCode"] is not None and (type(attempt["exitCode"]) is not int and attempt["exitCode"] not in ("timeout", "interrupted", "launch-failed"))) or
                    type(attempt["started"]) not in (int, float) or type(attempt["started"]) is bool or not math.isfinite(attempt["started"]) or
                    (attempt["elapsedSeconds"] is not None and (type(attempt["elapsedSeconds"]) not in (int, float) or attempt["elapsedSeconds"] < 0))):
                return False
            run_ids.add(attempt["runId"])
            usage = attempt["usage"]
            if usage is not None and (type(usage) is not dict or
                    set(usage) - {"requests", "inputTokens", "outputTokens", "estimatedRequests", "requestsWithUnknownUsage", "unknownCounts"} or
                    any(type(v) is not int or v < 0 for v in usage.values())):
                return False
        keys.add((row["program"], row["repeat"]))
        if row["status"] in ("validated", "failed", "refused") and row["attempts"][-1]["status"] != row["status"]:
            return False
        if row["status"] == "interrupted" and row["attempts"][-1]["status"] not in ("interrupted", "running"):
            return False
        if row["status"] == "validated" and row.get("result") not in ("PASS", "NON_RELEASE"):
            return False
        if row["status"] == "refused" and row.get("failureCode") != "agent-stop-refused":
            return False
    if "totals" in report:
        totals = report["totals"]
        expected_totals = {"denominatorRuns", "validatedRuns", "failedRuns", "refusedRuns", "interruptedRuns", "notRunRuns",
                           "inputTokens", "outputTokens", "unknownCounts", "interruptedInputTokens", "interruptedOutputTokens"}
        if type(totals) is not dict or set(totals) != expected_totals or any(type(v) is not int or v < 0 for v in totals.values()):
            return False
        expected = {"denominatorRuns": 10 * repeats,
                    "validatedRuns": sum(r["status"] == "validated" for r in rows),
                    "failedRuns": sum(r["status"] == "failed" for r in rows),
                    "refusedRuns": sum(r["status"] == "refused" for r in rows),
                    "interruptedRuns": sum(r["status"] == "interrupted" for r in rows),
                    "notRunRuns": sum(r["status"] == "not run" for r in rows),
                    "inputTokens": sum(a["usage"]["inputTokens"] for r in rows for a in r["attempts"] if a["usage"]),
                    "outputTokens": sum(a["usage"]["outputTokens"] for r in rows for a in r["attempts"] if a["usage"]),
                    "unknownCounts": sum(a["usage"]["unknownCounts"] for r in rows for a in r["attempts"] if a["usage"]),
                    "interruptedInputTokens": sum(a["usage"]["inputTokens"] for r in rows for a in r["attempts"] if a["usage"] and a["status"] == "interrupted"),
                    "interruptedOutputTokens": sum(a["usage"]["outputTokens"] for r in rows for a in r["attempts"] if a["usage"] and a["status"] == "interrupted")}
        if totals != expected:
            return False
    return keys == {(n, r) for n in CASES for r in range(1, repeats + 1)}


def signal_group(pgid, sig):
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        pass


def clean_group(pgid):
    signal_group(pgid, signal.SIGTERM)
    deadline = time.monotonic() + 0.3
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.01)
    signal_group(pgid, signal.SIGKILL)
    for _ in range(100):
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.01)


def main(argv=None):
    global INTERRUPTED
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path("build/install/llm_bin_patch/bin/llm_bin_patch"))
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("build/c-vul-patch-corpus"))
    parser.add_argument("--programs", nargs="+", choices=tuple(CASES), default=list(CASES))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--harness", choices=("builtin", "legacy-openai", "acp"), default="builtin")
    parser.add_argument("--timeout-seconds", type=int, default=1800)
    args = parser.parse_args(argv)
    if len(set(args.programs)) != len(args.programs): parser.error("duplicate programs are not allowed")
    if not 1 <= args.repeats <= 20 or args.timeout_seconds < 1: parser.error("invalid repeat or timeout")
    if args.harness == "builtin" and any(not os.environ.get(k) for k in ("BASE_URL", "API_KEY_FILE", "MODEL", "API_USER_LABEL")):
        parser.error("builtin harness requires BASE_URL, API_KEY_FILE, MODEL, and API_USER_LABEL")
    signal.signal(signal.SIGINT, on_signal); signal.signal(signal.SIGTERM, on_signal)
    output = (ROOT / args.output_dir).resolve() if not args.output_dir.is_absolute() else args.output_dir.resolve()
    if not output.is_relative_to(ROOT) or output == ROOT: parser.error("output-dir must be inside the repository")
    cli = args.cli.resolve(); input_dir = args.input_dir.resolve()
    if not cli.is_file() or not os.access(cli, os.X_OK): parser.error("installed application unavailable")
    jars = sorted((cli.parent.parent / "lib").glob("*.jar"))
    if not jars: parser.error("installed application libraries unavailable")
    output.mkdir(parents=True, exist_ok=True, mode=0o700); output.chmod(0o700)
    lock_path = output / ".lock"
    if lock_path.is_symlink(): parser.error("output lock is damaged")
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError: parser.error("output folder is already in use")
    report_path = output / "report.json"
    if report_path.is_symlink(): parser.error("existing report is damaged")
    resuming = report_path.exists()
    copied_dir = output / "inputs"
    if copied_dir.is_symlink(): parser.error("private input folder is damaged")
    copied_dir.mkdir(mode=0o700, exist_ok=True); copied_dir.chmod(0o700)
    inputs = {}
    for number in CASES:
        src = input_dir / f"binary_{number}"
        if src.is_file() and not src.is_symlink():
            dest = copied_dir / f"binary_{number}"
            if dest.is_symlink(): parser.error("private input copy is damaged")
            # A copy left by a run that stopped before its first report may be incomplete.
            if not resuming:
                partial = copied_dir / f"binary_{number}.tmp"
                partial.unlink(missing_ok=True)
                partial.write_bytes(src.read_bytes()); partial.chmod(0o700); os.replace(partial, dest)
            # The application runs the original in its sandbox, so the copy must stay executable.
            if not dest.is_file() or not os.access(dest, os.X_OK): parser.error("private input copy is damaged")
            inputs[number] = sha256(dest)
            if sha256(src) != inputs[number]: parser.error("an input differs from the copy this report uses")
    state_home = (output / ".state").resolve(); state_home.mkdir(mode=0o700, exist_ok=True)
    if resuming:
        try: report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError): parser.error("existing report is damaged")
        salt = report.get("salt") if type(report) is dict else None
        if type(salt) is not str or not valid_report(report, args.repeats, args.programs, inputs, config_hash(args, cli, jars, salt)):
            parser.error("existing report is damaged or settings, inputs, and rows differ")
        for row in report["results"]:
            for attempt in row["attempts"]:
                if attempt["status"] == "running":
                    attempt["status"] = "interrupted"
                    attempt["usage"] = usage_for(state_home, attempt["runId"])
                    if attempt["usage"] and isinstance(attempt["usage"].get("model"), str):
                        row["model"] = attempt["usage"].pop("model")
                    attempt["elapsedSeconds"] = max(0, round(time.time() - attempt["started"], 3))
        # Totals describe a finished pass; attempts saved from here on would contradict them.
        report.pop("totals", None)
        atomic_json(report_path, report)
    else:
        salt = uuid.uuid4().hex
        report = {"schemaVersion": 1, "salt": salt, "configurationSha256": config_hash(args, cli, jars, salt),
                  "repeats": args.repeats, "selectedPrograms": args.programs, "inputs": inputs, "results": []}
        for number, cwe in CASES.items():
            for repeat in range(1, args.repeats + 1):
                reason = "not selected" if number not in args.programs else "input missing" if number not in inputs else "not reached"
                report["results"].append({"program": number, "cwe": cwe, "repeat": repeat,
                    "status": "not run", "reason": reason, "attempts": [],
                    **({"inputSha256": inputs[number]} if number in inputs else {})})
        atomic_json(report_path, report)
    rows = {(r["program"], r["repeat"]): r for r in report["results"]}
    for number in args.programs:
        if number not in inputs: continue
        for repeat in range(1, args.repeats + 1):
            row = rows[(number, repeat)]
            if row["status"] in ("validated", "failed", "refused"): continue
            if INTERRUPTED: break
            copy = copied_dir / f"binary_{number}"
            if sha256(copy) != inputs[number]: raise SystemExit("copied input changed; refusing launch")
            attempt_no = len(row["attempts"]) + 1; run_id = f"patch-{uuid.uuid4().hex}"
            row["inputSha256"] = inputs[number]
            attempt = {"runId": run_id, "number": attempt_no, "status": "running", "exitCode": None,
                       "started": time.time(), "elapsedSeconds": None, "usage": None}
            row["attempts"].append(attempt); row.update(status="interrupted", reason=None)
            atomic_json(report_path, report)
            case_output = output / f"case-{number}-repeat-{repeat}-attempt-{attempt_no}"
            child_env = dict(os.environ); child_env["API_RUN_ID"] = run_id; child_env["XDG_STATE_HOME"] = str(state_home)
            cmd = [str(cli), "patch", str(copy), "--output", str(case_output), "--yes", "--case", number, "--harness", args.harness]
            started = time.monotonic(); process = None; code = None
            try:
                process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True, env=child_env)
                deadline = started + args.timeout_seconds
                while process.poll() is None and not INTERRUPTED and time.monotonic() < deadline:
                    time.sleep(0.05)
                if INTERRUPTED:
                    clean_group(process.pid); process.wait(); attempt.update(status="interrupted", exitCode="interrupted")
                elif process.poll() is None:
                    clean_group(process.pid); process.wait(); attempt.update(status="failed", exitCode="timeout")
                    row.update(status="failed", reason="timeout")
                else:
                    code = process.returncode; clean_group(process.pid)
                    evidence = result_evidence(case_output / "summary/result.json", number, inputs[number], code)
                    attempt.update(status=evidence["status"], exitCode=code)
                    row.update(evidence); row["status"] = evidence["status"]
            except OSError:
                attempt.update(status="failed", exitCode="launch-failed"); row.update(status="failed", reason="launch failed")
            finally:
                if process is not None: clean_group(process.pid)
                attempt["elapsedSeconds"] = round(time.monotonic() - started, 3)
                attempt["usage"] = usage_for(state_home, run_id)
                if attempt["usage"] and type(attempt["usage"].get("model")) is str:
                    row["model"] = attempt["usage"].pop("model")
                atomic_json(report_path, report)
            if INTERRUPTED: break
    totals = {"denominatorRuns": 10 * args.repeats,
              "validatedRuns": sum(r["status"] == "validated" for r in report["results"]),
              "failedRuns": sum(r["status"] == "failed" for r in report["results"]),
              "refusedRuns": sum(r["status"] == "refused" for r in report["results"]),
              "interruptedRuns": sum(r["status"] == "interrupted" for r in report["results"]),
              "notRunRuns": sum(r["status"] == "not run" for r in report["results"]),
              "inputTokens": sum(a["usage"]["inputTokens"] for r in report["results"] for a in r["attempts"] if a["usage"]),
              "outputTokens": sum(a["usage"]["outputTokens"] for r in report["results"] for a in r["attempts"] if a["usage"]),
              "unknownCounts": sum(a["usage"]["unknownCounts"] for r in report["results"] for a in r["attempts"] if a["usage"]),
              "interruptedInputTokens": sum(a["usage"]["inputTokens"] for r in report["results"] for a in r["attempts"] if a["usage"] and a["status"] == "interrupted"),
              "interruptedOutputTokens": sum(a["usage"]["outputTokens"] for r in report["results"] for a in r["attempts"] if a["usage"] and a["status"] == "interrupted")}
    report["totals"] = totals; atomic_json(report_path, report)
    return 130 if INTERRUPTED else 0 if totals["validatedRuns"] == len(args.programs) * args.repeats else 1


if __name__ == "__main__":
    try: raise SystemExit(main())
    except KeyboardInterrupt: raise SystemExit(130)
    except OSError: raise SystemExit("runner could not access required files")
