#!/usr/bin/env python3
"""Run the pinned c-vul binaries through patch and retain resumable, redacted results."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
CASES = {
    "01": "CWE-787", "02": "CWE-125", "03": "CWE-416", "04": "CWE-415",
    "05": "CWE-134", "06": "CWE-190", "07": "CWE-476", "08": "CWE-908",
    "09": "CWE-401", "10": "CWE-78",
}
PHASES = ("inspect", "reconstruct", "compile", "reproduce", "patch", "verify")
FAILURE_REASON_PREFIX = "reconstructed program did not reproduce CWE-"
STOP_CODE = re.compile(r"\[(agent-(?:stop|failure)-[a-z-]+)\]\s*$")
PATCHED_BUILD = "patched sanitizer build"
CHECK_LABELS = {
    "original behavior observation", "meaningful standalone reconstruction", "reconstructed sanitizer build",
    "CWE-787 reproduction", "case-specific reproduction", "source patch approval", "patched sanitizer build",
    "sanitizer security validation", "hardened release build", "binary hardening inspection", "behavior validation",
}


class RunInterrupted(Exception):
    pass


def interrupt(_signum, _frame):
    raise RunInterrupted()


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            value.update(block)
    return value.hexdigest()


def publish(path, report):
    rows = report.get("results", [])
    requested = set(report.get("selectedPrograms", []))
    requested_runs = sum(row.get("program") in requested for row in rows)
    report["totals"] = {
        "requestedRuns": report.get("requestedRuns", requested_runs),
        "denominatorRuns": report.get("denominatorRuns", 10 * report.get("repeats", 1)),
        "validatedRuns": sum(row.get("validated") is True for row in rows),
        "publishedRuns": sum(row.get("published") is True for row in rows),
        "validatedWithWeaknessPresentBeforePatch": sum(
            row.get("validated") is True and row.get("weaknessBeforePatch") == "seen" for row in rows),
        "finishedRuns": sum(row.get("status") in ("validated", "failed", "refused") for row in rows),
        "notRunFailedOrRefused": sum(row.get("status") != "validated" for row in rows),
        "requestedNotValidated": sum(
            row.get("program") in requested and row.get("validated") is not True for row in rows),
        "stopCodes": {code: sum(row.get("stopCode") == code for row in rows)
                      for code in sorted({row.get("stopCode") for row in rows if row.get("stopCode")})},
        "usage": {
            "runsWithoutUsage": sum(row.get("status") in ("validated", "failed", "refused") and
                                     row.get("usage") == "not available" for row in rows),
            "requests": sum(row.get("usage", {}).get("requests", 0) for row in rows
                            if isinstance(row.get("usage"), dict)),
            "inputTokens": sum(row.get("usage", {}).get("inputTokens", 0) for row in rows
                               if isinstance(row.get("usage"), dict)),
            "outputTokens": sum(row.get("usage", {}).get("outputTokens", 0) for row in rows
                                if isinstance(row.get("usage"), dict)),
            "estimatedRequests": sum(row.get("usage", {}).get("estimatedRequests", 0) for row in rows
                                     if isinstance(row.get("usage"), dict)),
            "requestsWithUnknownUsage": sum(row.get("usage", {}).get("requestsWithUnknownUsage", 0)
                                             for row in rows if isinstance(row.get("usage"), dict)),
        },
    }
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def read_usage(run_id):
    state_home = Path(os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state"))
    path = state_home / "llm_bin_patch" / "usage.jsonl"
    if path.is_symlink() or not path.is_file():
        return "not available"
    selected = []
    try:
        with path.open("rb") as stream:
            for raw in stream:
                if not raw.endswith(b"\n"):
                    continue
                try:
                    record = json.loads(raw)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if isinstance(record, dict) and record.get("runId") == run_id:
                    selected.append(record)
    except OSError:
        return "not available"
    if not selected:
        return "not available"
    return {
        "requests": len(selected),
        "inputTokens": sum(item["inputTokens"] or 0 for item in selected
                           if isinstance(item.get("inputTokens"), int)),
        "outputTokens": sum(item["outputTokens"] or 0 for item in selected
                            if isinstance(item.get("outputTokens"), int)),
        "estimatedRequests": sum(item.get("estimated") is True for item in selected),
        "requestsWithUnknownUsage": sum(not isinstance(item.get("inputTokens"), int) or
                                        not isinstance(item.get("outputTokens"), int) for item in selected),
    }


def summary_facts(path):
    if not path.is_file() or path.is_symlink():
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    phases = {}
    for line in text.splitlines():
        match = re.match(r"^\| (inspect|reconstruct|compile|reproduce|patch|verify) \| (PASS|FAIL|NOT_RUN|RUNNING) \|", line)
        if match:
            phases[match.group(1)] = match.group(2)
    failure = re.search(r"^- Failure phase and reason: (inspect|reconstruct|compile|reproduce|patch|verify)(?::|;)(.*)$",
                        text, re.MULTILINE)
    failure_phase = failure.group(1) if failure else None
    failure_reason = failure.group(2).strip() if failure else ""
    checks = set(re.findall(r"^\| ([^|]+) \| PASS \|", text, re.MULTILINE)) & CHECK_LABELS
    isolation = re.search(r"^- Execution isolation: .*networkIsolated=(true|false); credentialsIsolated=(true|false)$",
                          text, re.MULTILINE)
    result_match = re.search(r"^- Result: (PASS|NON_RELEASE|FAIL|UNAVAILABLE)$", text, re.MULTILINE)
    result = result_match.group(1) if result_match else "not available"
    compile_status = phases.get("compile")
    reproduce_status = phases.get("reproduce")
    if compile_status == "PASS" and reproduce_status == "PASS":
        before, before_reason = "seen", "compile and reproduce phases passed"
    elif (compile_status == "PASS" and reproduce_status == "FAIL" and failure_phase == "reproduce" and
          failure_reason.startswith(FAILURE_REASON_PREFIX)):
        before, before_reason = "not seen", "reproduce: recovered source did not reproduce the selected weakness"
    else:
        before, before_reason = "could not be checked", failure_phase or "phase facts unavailable or withheld"
    if "sanitizer security validation" in checks:
        after, after_reason = "not seen", "sanitizer security validation passed"
    elif (phases.get("verify") == "FAIL" and PATCHED_BUILD in checks):
        after, after_reason = "security check failed", "verify: patched sanitizer build passed; later validation did not"
    else:
        after, after_reason = "could not be checked", failure_phase or "phase facts unavailable or withheld"
    stop_match = STOP_CODE.search(failure_reason)
    stop_code = stop_match.group(1) if stop_match else None
    validated = result in ("PASS", "NON_RELEASE")
    return {
        "result": result,
        "validated": validated,
        "published": result == "PASS",
        "status": "validated" if validated else "refused" if stop_code == "agent-stop-refused" else "failed",
        "stopCode": stop_code,
        "sandbox": ({"networkIsolated": isolation.group(1) == "true",
                     "credentialsIsolated": isolation.group(2) == "true"} if isolation else "not available"),
        "phases": {phase: phases.get(phase, "not available") for phase in PHASES},
        "build": {
            "recoveredSource": "PASS" if "reconstructed sanitizer build" in checks else "not available",
            "patchedSanitizer": "PASS" if PATCHED_BUILD in checks else "not available",
            "hardenedRelease": "PASS" if "hardened release build" in checks else "not available",
        },
        "behaviorChecks": {
            "sanitizerSecurityValidation": "PASS" if "sanitizer security validation" in checks else "not available",
            "behaviorValidation": "PASS" if "behavior validation" in checks else "not available",
        },
        "checks": sorted(checks),
        "weaknessBeforePatch": before,
        "weaknessBeforeReason": before_reason,
        "weaknessAfterPatch": after,
        "weaknessAfterReason": after_reason,
    }


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path("build/install/llm_bin_patch/bin/llm_bin_patch"))
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("build/c-vul-patch-corpus"))
    parser.add_argument("--programs", nargs="+", choices=tuple(CASES), default=list(CASES))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--harness", choices=("builtin", "legacy-openai", "acp"), default="builtin")
    parser.add_argument("--timeout-seconds", type=int, default=1800)
    args = parser.parse_args(arguments)
    if args.harness == "builtin":
        for setting in ("BASE_URL", "API_KEY_FILE", "MODEL", "API_USER_LABEL"):
            if not os.environ.get(setting):
                parser.error(f"builtin harness requires {setting}")
    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    if not 1 <= args.repeats <= 20 or args.timeout_seconds < 1:
        parser.error("repeats must be 1..20 and timeout-seconds must be positive")
    output = (ROOT / args.output_dir).resolve() if not args.output_dir.is_absolute() else args.output_dir.resolve()
    if not output.is_relative_to(ROOT) or output == ROOT:
        parser.error("output-dir must be a child of the repository")
    input_dir = args.input_dir.resolve()
    cli = args.cli.resolve()
    if not cli.is_file() or not os.access(cli, os.X_OK):
        parser.error("installed application is not executable")
    def safe_setting(name):
        value = os.environ.get(name, "")
        return value if re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value) else "not available"
    jars = list((cli.parent.parent / "lib").glob("llm-bin-patch-*.jar"))
    configuration = {
        "model": safe_setting("MODEL"),
        "reasoningEffort": safe_setting("REASONING_EFFORT"),
        "launcherSha256": digest(cli),
        "mainJarSha256": digest(jars[0]) if len(jars) == 1 else "not available",
    }
    inputs = {}
    for number in args.programs:
        path = input_dir / f"binary_{number}"
        if path.is_file() and not path.is_symlink():
            inputs[number] = path
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    report_path = output / "report.json"
    identities = {number: digest(input_dir / f"binary_{number}") for number in CASES
                  if (input_dir / f"binary_{number}").is_file() and
                  not (input_dir / f"binary_{number}").is_symlink()}
    if report_path.exists():
        if report_path.is_symlink():
            parser.error("report path must not be a symbolic link")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        if (report.get("inputs") != identities or report.get("repeats") != args.repeats or
                report.get("harness") != args.harness or report.get("selectedPrograms") != list(args.programs) or
                report.get("configuration") != configuration):
            parser.error("existing report does not match this invocation")
    else:
        report = {
            "schemaVersion": 1, "harness": args.harness, "repeats": args.repeats,
            "inputs": identities, "selectedPrograms": list(args.programs),
            "requestedRuns": len(args.programs) * args.repeats,
            "denominatorRuns": len(CASES) * args.repeats,
            "configuration": configuration, "results": [],
        }
        for number in CASES:
            if number not in args.programs:
                for repeat in range(1, args.repeats + 1):
                    report["results"].append({
                        "program": number, "cwe": CASES[number], "repeat": repeat,
                        "status": "not run", "exitCode": "not available",
                        "validated": False, "published": False, "stopCode": None,
                        "usage": "not available",
                        "weaknessBeforePatch": "could not be checked",
                        "weaknessBeforeReason": "program was not selected",
                        "weaknessAfterPatch": "could not be checked",
                        "weaknessAfterReason": "program was not selected",
                    })
    completed = {(row["program"], row["repeat"]) for row in report["results"]
                 if row.get("status") in ("validated", "failed", "refused")}
    for number in args.programs:
        if number in inputs:
            continue
        for repeat in range(1, args.repeats + 1):
            key = (number, repeat)
            if key not in completed:
                report["results"] = [old for old in report["results"]
                                     if (old.get("program"), old.get("repeat")) != key]
                report["results"].append({
                    "program": number, "cwe": CASES[number], "repeat": repeat,
                    "status": "not run", "exitCode": "not available",
                    "validated": False, "published": False, "stopCode": None,
                    "usage": "not available",
                    "weaknessBeforePatch": "could not be checked",
                    "weaknessBeforeReason": "pinned input binary was unavailable",
                    "weaknessAfterPatch": "could not be checked",
                    "weaknessAfterReason": "pinned input binary was unavailable",
                })
                completed.add(key)
                publish(report_path, report)
    for number, binary in inputs.items():
        for repeat in range(1, args.repeats + 1):
            key = (number, repeat)
            if key in completed:
                continue
            previous = next((old for old in report["results"]
                             if (old.get("program"), old.get("repeat")) == key), None)
            attempt = (previous.get("attempt", 0) + 1) if previous else 1
            case_output = output / f"case-{number}-repeat-{repeat}" / f"attempt-{attempt}"
            case_output.mkdir(mode=0o700, parents=True, exist_ok=True)
            row = {
                "program": number, "cwe": CASES[number], "repeat": repeat,
                "attempt": attempt,
                "stopCode": None,
                "inputSha256": identities[number], "status": "running",
                "validated": False, "published": False,
                "exitCode": "not available", "elapsedSeconds": "not available",
                "usage": "not available", "build": "not available",
                "behaviorChecks": "not available", "weaknessBeforePatch": "could not be checked",
                "weaknessBeforeReason": "run did not finish with a readable application summary",
                "weaknessAfterPatch": "could not be checked",
                "weaknessAfterReason": "run did not finish with a readable application summary",
            }
            report["results"] = [old for old in report["results"] if (old.get("program"), old.get("repeat")) != key]
            report["results"].append(row)
            publish(report_path, report)
            started = time.monotonic()
            run_id = f"corpus-{uuid.uuid4().hex[:10]}-{number}-{repeat}-{attempt}"
            row["runId"] = run_id
            command = [str(cli), "patch", str(binary), "--output", str(case_output), "--yes",
                       "--case", number, "--harness", args.harness]
            child_env = dict(os.environ)
            child_env["API_RUN_ID"] = run_id
            try:
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, start_new_session=True, env=child_env)
                try:
                    exit_code = process.wait(timeout=args.timeout_seconds)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    exit_code = "timeout"
                except RunInterrupted:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                    row["exitCode"] = "interrupted"
                    row["elapsedSeconds"] = round(time.monotonic() - started, 3)
                    row["usage"] = read_usage(run_id)
                    row["status"] = "running"
                    publish(report_path, report)
                    raise
                row["exitCode"] = exit_code
                row["elapsedSeconds"] = round(time.monotonic() - started, 3)
                row["usage"] = read_usage(run_id)
                facts = summary_facts(case_output / "summary/SUMMARY.md")
                if facts is not None:
                    row.update(facts)
                else:
                    row["status"] = "failed"
            except OSError:
                row["exitCode"] = "could not start"
                row["elapsedSeconds"] = round(time.monotonic() - started, 3)
                row["status"] = "failed"
                row["usage"] = read_usage(run_id)
            publish(report_path, report)
    publish(report_path, report)
    return 0 if report["totals"]["requestedNotValidated"] == 0 else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RunInterrupted:
        raise SystemExit(130)
