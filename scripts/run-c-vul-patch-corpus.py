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

ROOT = Path(__file__).resolve().parent.parent
CASES = {
    "01": "CWE-787", "02": "CWE-125", "03": "CWE-416", "04": "CWE-415",
    "05": "CWE-134", "06": "CWE-190", "07": "CWE-476", "08": "CWE-908",
    "09": "CWE-401", "10": "CWE-78",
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
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def summary_facts(path, case):
    if not path.is_file() or path.is_symlink():
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    result = re.search(r"^- Result: (PASS|NON_RELEASE|FAIL|UNAVAILABLE)$", text, re.MULTILINE)
    checks = {}
    for line in text.splitlines():
        match = re.match(r"^\| ([^|]+) \| (PASS|FAIL|NOT_RUN|RUNNING) \|", line)
        if match:
            checks[match.group(1).strip()] = match.group(2)
    reproduction = "CWE-787 reproduction" if case == "01" else "case-specific reproduction"
    isolation = re.search(r"^- Execution isolation: .*networkIsolated=(true|false); credentialsIsolated=(true|false)$",
                          text, re.MULTILINE)
    pre = checks.get("reconstructed sanitizer build")
    finding = checks.get(reproduction)
    post = checks.get("sanitizer security validation")
    return {
        "result": result.group(1) if result else "not available",
        "sandbox": ({"networkIsolated": isolation.group(1) == "true",
                     "credentialsIsolated": isolation.group(2) == "true"} if isolation else "not available"),
        "build": {
            "recoveredSource": pre or "not available",
            "patchedSanitizer": checks.get("patched sanitizer build", "not available"),
            "hardenedRelease": checks.get("hardened release build", "not available"),
            "compilerOptions": "not available",
            "compilerOptionsReason": "the application summary does not expose compiler arguments",
        },
        "behaviorChecks": {
            "securityValidation": post or "not available",
            "behaviorValidation": checks.get("behavior validation", "not available"),
        },
        "weaknessBeforePatch": (
            "weakness still there" if pre == "PASS" and finding == "PASS" else
            "could not be checked"
        ),
        "weaknessBeforeReason": (
            "the application recorded the recovered-source build and reproduction as passing" if pre == "PASS" and finding == "PASS" else
            "the application recorded a recovered-source build but the reproduction check did not pass" if pre == "PASS" else
            "the application summary did not record a passing recovered-source build and reproduction"
        ),
        "weaknessAfterPatch": (
            "weakness already gone" if post == "PASS" else
            "weakness still there" if post == "FAIL" else
            "could not be checked"
        ),
        "weaknessAfterReason": (
            "the application recorded sanitizer security validation as passing" if post == "PASS" else
            "the application recorded sanitizer security validation as failing" if post == "FAIL" else
            "the application summary did not record sanitizer security validation"
        ),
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
                report.get("harness") != args.harness or report.get("selectedPrograms") != list(args.programs)):
            parser.error("existing report does not match this invocation")
    else:
        report = {
            "schemaVersion": 1, "harness": args.harness, "repeats": args.repeats,
            "inputs": identities, "selectedPrograms": list(args.programs), "results": [],
        }
        for number in CASES:
            if number not in args.programs:
                for repeat in range(1, args.repeats + 1):
                    report["results"].append({
                        "program": number, "cwe": CASES[number], "repeat": repeat,
                        "status": "not run", "exitCode": "not available",
                        "weaknessBeforePatch": "could not be checked",
                        "weaknessBeforeReason": "program was not selected",
                        "weaknessAfterPatch": "could not be checked",
                        "weaknessAfterReason": "program was not selected",
                    })
    completed = {(row["program"], row["repeat"]) for row in report["results"]
                 if row.get("status") in ("passed", "failed", "refused")}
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
                "inputSha256": identities[number], "status": "running",
                "exitCode": "not available", "elapsedSeconds": "not available",
                "tokens": "not available", "build": "not available",
                "behaviorChecks": "not available", "weaknessBeforePatch": "could not be checked",
                "weaknessBeforeReason": "run did not finish with a readable application summary",
                "weaknessAfterPatch": "could not be checked",
                "weaknessAfterReason": "run did not finish with a readable application summary",
            }
            report["results"] = [old for old in report["results"] if (old.get("program"), old.get("repeat")) != key]
            report["results"].append(row)
            publish(report_path, report)
            started = time.monotonic()
            command = [str(cli), "patch", str(binary), "--output", str(case_output), "--yes",
                       "--case", number, "--harness", args.harness]
            try:
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, start_new_session=True)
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
                    raise
                row["exitCode"] = exit_code
                row["elapsedSeconds"] = round(time.monotonic() - started, 3)
                facts = summary_facts(case_output / "summary/SUMMARY.md", number)
                if facts is not None:
                    row.update(facts)
                row["status"] = ("passed" if row.get("result") == "PASS" else
                                  "refused" if row.get("result") == "UNAVAILABLE" else "failed")
            except OSError:
                row["exitCode"] = "could not start"
                row["elapsedSeconds"] = round(time.monotonic() - started, 3)
                row["status"] = "failed"
            publish(report_path, report)
    repaired = sum(row.get("weaknessBeforePatch") == "weakness still there" and
                   row.get("weaknessAfterPatch") == "weakness already gone" and row.get("result") == "PASS"
                   for row in report["results"])
    report["totals"] = {
        "requestedRuns": len(args.programs) * args.repeats,
        "denominatorRuns": len(CASES) * args.repeats,
        "finishedRuns": sum(row.get("status") in ("passed", "failed", "refused") for row in report["results"]),
        "patchedUsualWay": sum(row.get("result") == "PASS" for row in report["results"]),
        "patchedWithWeaknessPresentBeforePatch": repaired,
        "notRunFailedOrRefused": sum(row.get("status") not in ("passed",) for row in report["results"]),
    }
    publish(report_path, report)
    return 0 if report["totals"]["notRunFailedOrRefused"] == 0 else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RunInterrupted:
        raise SystemExit(130)
