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
SETTINGS = ("BASE_URL", "MODEL", "REASONING_EFFORT", "API_USER_LABEL", "BINARY_RUNNER_DIR", "JAVA_OPTS", "LLM_BIN_PATCH_OPTS")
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
USAGE = {"requests", "inputTokens", "outputTokens", "estimatedRequests", "requestsWithUnknownUsage", "unknownCounts"}
INTERRUPTED = False
OBSOLETE_ROUTE_MESSAGE = ("The acp and legacy-openai routes were removed. Remove --harness, ACP_HARNESS and ACP_CONFIG_FILE, "
                          "and set BASE_URL, API_KEY_FILE, MODEL and API_USER_LABEL (optional: REASONING_EFFORT).")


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
    counts = dict.fromkeys(sorted(USAGE), 0)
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
    return counts if counts["requests"] else None


def result_evidence(path, number, input_hash, exit_code):
    """Classify one finished process. Only complete evidence that agrees with itself and the exit code counts."""
    expected = {"schemaVersion", "kind", "case", "cwe", "inputSha256", "result", "failurePhase", "failureCode",
                "phases", "checks", "networkIsolated", "credentialsIsolated", "weaknessBefore", "weaknessAfter"}
    statuses = ("PASS", "FAIL", "RUNNING", "NOT_RUN")
    required = (CHECKS - {"case-reproduction"}) | {"cwe-787-reproduction"} if number == "01" else CHECKS
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if type(value) is not dict or set(value) != expected:
            raise ValueError()
        phases, before, after, failure = value["phases"], value["weaknessBefore"], value["weaknessAfter"], value["failurePhase"]
        if (type(value["schemaVersion"]) is not int or value["schemaVersion"] != 1 or
                value["kind"] != "mvp-patch-result-v1" or value["case"] != number or
                value["cwe"] != CASES[number] or value["inputSha256"] != input_hash or
                value["result"] not in ("PASS", "NON_RELEASE", "FAIL") or value["failureCode"] not in FAILURE_CODES or
                type(value["networkIsolated"]) is not bool or type(value["credentialsIsolated"]) is not bool or
                before not in ("seen", "not-seen", "undetermined") or after not in ("seen", "not-seen", "undetermined") or
                type(phases) is not dict or set(phases) != set(PHASES) or any(s not in statuses for s in phases.values()) or
                type(value["checks"]) is not list):
            raise ValueError()
        found = {}
        for check in value["checks"]:
            if (type(check) is not dict or set(check) != {"id", "status"} or check["id"] not in required or
                    check["status"] not in statuses or check["id"] in found):
                raise ValueError()
            found[check["id"]] = check["status"]
        passed = value["result"] != "FAIL"
        if passed != (exit_code == 0) or passed != (failure is None) or passed != (value["failureCode"] == "none"):
            raise ValueError()
        if passed:
            if (any(s != "PASS" for s in phases.values()) or set(found) != required or any(s != "PASS" for s in found.values()) or
                    not value["networkIsolated"] or not value["credentialsIsolated"] or (before, after) != ("seen", "not-seen")):
                raise ValueError()
        else:
            at = PHASES.index(failure)
            if any(phases[p] != ("PASS" if i < at else "FAIL" if i == at else "NOT_RUN") for i, p in enumerate(PHASES)):
                raise ValueError()
        # A definite weakness fact needs the check that observes it. The phase can still fail after its check passed.
        reproduced = found.get("cwe-787-reproduction" if number == "01" else "case-reproduction") == "PASS"
        validated = found.get("sanitizer-security-validation") == "PASS"
        if ((before == "seen") != reproduced or (before == "not-seen" and phases["reproduce"] != "FAIL") or
                (after != "undetermined" and (phases["verify"] == "NOT_RUN" or found.get("patched-sanitizer-build") != "PASS")) or
                (after == "not-seen" and not validated) or
                # Once the instrumented run passed, only the release build can still show the weakness.
                (after == "seen" and validated and found.get("binary-hardening-inspection") != "PASS")):
            raise ValueError()
        refused = value["failureCode"] == "agent-stop-refused"
        return {"status": "validated" if passed else "refused" if refused else "failed",
                "reason": None if passed or refused else value["failureCode"], "result": value["result"],
                "weaknessBefore": before, "weaknessAfter": after, "phases": phases, "checks": found,
                "networkIsolated": value["networkIsolated"], "credentialsIsolated": value["credentialsIsolated"],
                "failureCode": value["failureCode"]}
    except (OSError, ValueError, TypeError, KeyError):
        return {"status": "failed", "reason": "inconsistent evidence", "failureCode": "validation-failed"}


def config_hash(args, cli, jars, salt):
    obj = {"settings": {name: os.environ.get(name) for name in SETTINGS}, "timeout": args.timeout_seconds,
           "launcher": sha256(cli), "jars": {p.name: sha256(p) for p in jars}, "salt": salt}
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def case_folder(output, number, repeat, attempt):
    return output / f"case-{number}-repeat-{repeat}-{attempt['runId']}"


def build_row(output, number, repeat, attempts, selected, inputs):
    """The one row that the attempts and their evidence files support."""
    row = {"program": number, "cwe": CASES[number], "repeat": repeat, "attempts": attempts}
    if number in inputs:
        row["inputSha256"] = inputs[number]
    if not attempts:
        reason = "not selected" if number not in selected else "input missing" if number not in inputs else "not reached"
        return {**row, "status": "not run", "reason": reason}
    last = attempts[-1]
    if last["status"] in ("running", "interrupted"):
        return {**row, "status": "interrupted", "reason": None}
    if type(last["exitCode"]) is not int:
        return {**row, "status": "failed", "reason": last["exitCode"]}
    evidence = case_folder(output, number, repeat, last) / "summary/result.json"
    return {**row, **result_evidence(evidence, number, inputs[number], last["exitCode"])}


def valid_attempts(attempts, run_ids):
    if type(attempts) is not list:
        return False
    for index, attempt in enumerate(attempts, 1):
        if (type(attempt) is not dict or
                set(attempt) != {"runId", "number", "status", "exitCode", "started", "elapsedSeconds", "usage"} or
                attempt["number"] != index or type(attempt["runId"]) is not str or
                not re.fullmatch(r"patch-[0-9a-f]{32}", attempt["runId"]) or attempt["runId"] in run_ids):
            return False
        run_ids.add(attempt["runId"])
        code = attempt["exitCode"]
        # Only an interrupted attempt is followed by another one.
        if attempt["status"] == "interrupted" or (attempt["status"] == "running" and index == len(attempts)):
            if code not in (None, "interrupted"):
                return False
        elif (index != len(attempts) or attempt["status"] not in ("validated", "failed", "refused") or
                (type(code) is not int and code not in ("timeout", "launch-failed"))):
            return False
        for name in ("started", "elapsedSeconds"):
            number = attempt[name]
            if number is None and name == "elapsedSeconds":
                continue
            if type(number) not in (int, float) or not math.isfinite(number) or number < 0:
                return False
        usage = attempt["usage"]
        if usage is not None and (type(usage) is not dict or set(usage) != USAGE or
                                  any(type(v) is not int or v < 0 for v in usage.values())):
            return False
    return True


def valid_report(report, output, args, inputs, config):
    """Accept an earlier report only if every row still follows from its attempts and evidence files."""
    if (set(report) - {"totals"} != {"schemaVersion", "salt", "configurationSha256", "repeats", "selectedPrograms", "inputs", "results"} or
            report["schemaVersion"] != 1 or report["repeats"] != args.repeats or report["selectedPrograms"] != args.programs or
            report["inputs"] != inputs or report["configurationSha256"] != config or type(report["results"]) is not list):
        return False
    keys = [(n, r) for n in CASES for r in range(1, args.repeats + 1)]
    run_ids = set()
    if len(report["results"]) != len(keys):
        return False
    for (number, repeat), row in zip(keys, report["results"]):
        if type(row) is not dict or not valid_attempts(row.get("attempts"), run_ids):
            return False
        if row["attempts"] and (number not in args.programs or number not in inputs):
            return False
        expected = build_row(output, number, repeat, row["attempts"], args.programs, inputs)
        if row != expected or (row["attempts"] and row["attempts"][-1]["status"] not in ("running", row["status"])):
            return False
    return "totals" not in report or report["totals"] == totals_for(report["results"])


def totals_for(rows):
    def tokens(name, interrupted=False):
        return sum(a["usage"][name] for r in rows for a in r["attempts"]
                   if a["usage"] and (not interrupted or a["status"] == "interrupted"))
    counts = {key: sum(r["status"] == status for r in rows) for key, status in (
        ("validatedRuns", "validated"), ("failedRuns", "failed"), ("refusedRuns", "refused"),
        ("interruptedRuns", "interrupted"), ("notRunRuns", "not run"))}
    return {"denominatorRuns": len(rows), **counts,
            "inputTokens": tokens("inputTokens"), "outputTokens": tokens("outputTokens"),
            "unknownCounts": tokens("unknownCounts"), "interruptedInputTokens": tokens("inputTokens", True),
            "interruptedOutputTokens": tokens("outputTokens", True)}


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
    argv = sys.argv[1:] if argv is None else list(argv)
    # As in the application, presence alone counts. Refuse before the parser can repeat a value in its own message.
    if (any(a == "--harness" or a.startswith("--harness=") for a in argv)
            or any(k in os.environ for k in ("ACP_HARNESS", "ACP_CONFIG_FILE"))):
        print(OBSOLETE_ROUTE_MESSAGE, file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path("build/install/llm_bin_patch/bin/llm_bin_patch"))
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("build/c-vul-patch-corpus"))
    parser.add_argument("--programs", nargs="+", choices=tuple(CASES), default=list(CASES))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--timeout-seconds", type=int, default=1800)
    args = parser.parse_args(argv)
    if len(set(args.programs)) != len(args.programs): parser.error("duplicate programs are not allowed")
    if not 1 <= args.repeats <= 20 or args.timeout_seconds < 1: parser.error("invalid repeat or timeout")
    if any(not os.environ.get(k) for k in ("BASE_URL", "API_KEY_FILE", "MODEL", "API_USER_LABEL")):
        parser.error("the built-in route requires BASE_URL, API_KEY_FILE, MODEL, and API_USER_LABEL")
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
        if type(salt) is not str or not valid_report(report, output, args, inputs, config_hash(args, cli, jars, salt)):
            parser.error("existing report is damaged or settings, inputs, and rows differ")
        for row in report["results"]:
            for attempt in row["attempts"]:
                if attempt["status"] == "running":
                    # The lock is free, so the application of that attempt has ended and its usage is final.
                    # Nobody saw when it ended, so its elapsed time stays unknown.
                    attempt.update(status="interrupted", usage=usage_for(state_home, attempt["runId"]))
        # Totals describe a finished pass; attempts saved from here on would contradict them.
        report.pop("totals", None)
    else:
        salt = uuid.uuid4().hex
        report = {"schemaVersion": 1, "salt": salt, "configurationSha256": config_hash(args, cli, jars, salt),
                  "repeats": args.repeats, "selectedPrograms": args.programs, "inputs": inputs,
                  "results": [build_row(output, number, repeat, [], args.programs, inputs)
                              for number in CASES for repeat in range(1, args.repeats + 1)]}
    atomic_json(report_path, report)
    rows = report["results"]
    for position, row in enumerate(rows):
        number, repeat, attempts = row["program"], row["repeat"], row["attempts"]
        if INTERRUPTED: break
        if number not in args.programs or number not in inputs or row["status"] in ("validated", "failed", "refused"): continue
        copy = copied_dir / f"binary_{number}"
        if sha256(copy) != inputs[number]: raise SystemExit("copied input changed; refusing launch")
        attempt = {"runId": f"patch-{uuid.uuid4().hex}", "number": len(attempts) + 1, "status": "running", "exitCode": None,
                   "started": time.time(), "elapsedSeconds": None, "usage": None}
        attempts.append(attempt)
        rows[position] = build_row(output, number, repeat, attempts, args.programs, inputs)
        atomic_json(report_path, report)
        child_env = dict(os.environ, API_RUN_ID=attempt["runId"], XDG_STATE_HOME=str(state_home))
        cmd = [str(cli), "patch", str(copy), "--output", str(case_folder(output, number, repeat, attempt)), "--yes",
               "--case", number]
        started = time.monotonic(); process = None
        try:
            # The application inherits the lock. If this runner is killed, no other one can start until the application ends.
            process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       start_new_session=True, env=child_env, pass_fds=(lock_fd,))
            deadline = started + args.timeout_seconds
            while process.poll() is None and not INTERRUPTED and time.monotonic() < deadline:
                time.sleep(0.05)
            code = "interrupted" if INTERRUPTED else "timeout" if process.poll() is None else process.returncode
        except OSError:
            code = "launch-failed"
        finally:
            if process is not None: clean_group(process.pid); process.wait()
        attempt.update(status="interrupted" if code == "interrupted" else "failed", exitCode=code,
                       elapsedSeconds=round(time.monotonic() - started, 3), usage=usage_for(state_home, attempt["runId"]))
        rows[position] = build_row(output, number, repeat, attempts, args.programs, inputs)
        attempt["status"] = rows[position]["status"]
        atomic_json(report_path, report)
    totals = totals_for(rows)
    report["totals"] = totals; atomic_json(report_path, report)
    return 130 if INTERRUPTED else 0 if totals["validatedRuns"] == len(args.programs) * args.repeats else 1


if __name__ == "__main__":
    try: raise SystemExit(main())
    except KeyboardInterrupt: raise SystemExit(130)
    except OSError: raise SystemExit("runner could not access required files")
