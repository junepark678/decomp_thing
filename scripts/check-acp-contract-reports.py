#!/usr/bin/env python3
"""Check the JUnit reports of the containment contract against a fixed suite inventory.

Every containment suite must leave a report, and every one of its cases must have executed. A missing report,
a suite that ran only part of its cases, a suite the inventory does not name, a failure and a skip are each a
refusal. The inventory lists the exact number of cases per suite, so a case that silently stops being
discovered is noticed the same way as a deleted one.
"""

import argparse
import json
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET

REPOSITORY = pathlib.Path(__file__).resolve().parents[1]
INVENTORY = REPOSITORY / "scripts/acp-contract-suites.json"
PACKAGES = ("decompengine.acp.", "decompengine.agent.")
FIELDS = ("tests", "failures", "errors", "skipped")


def load_inventory(path=INVENTORY):
    document = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    suites = document.get("suites")
    if document.get("schemaVersion") != 1 or not isinstance(suites, dict) or not suites or any(
        not isinstance(name, str) or not name.startswith(PACKAGES)
        or not isinstance(count, int) or isinstance(count, bool) or count < 1
        for name, count in suites.items()
    ):
        raise ValueError("containment suite inventory is malformed")
    return suites


def read_reports(directory):
    """Return one record per report: the declared totals and the cases counted from the report body."""
    suites = []
    for path in sorted(pathlib.Path(directory).glob("TEST-*.xml")):
        suite = ET.parse(path).getroot()
        cases = suite.findall("testcase")
        record = {"name": suite.attrib["name"]}
        record.update({field: int(suite.attrib.get(field, 0)) for field in FIELDS})
        record["cases"] = len(cases)
        record["executed"] = sum(1 for case in cases if case.find("skipped") is None)
        suites.append(record)
    return suites


def evaluate(suites, inventory):
    """Return the totals and every reason the reports do not qualify. An empty problem list means qualified."""
    problems = []
    seen = {}
    for suite in suites:
        name = suite["name"]
        if not name.startswith(PACKAGES):
            problems.append(f"unexpected report outside the containment packages: {name}")
            continue
        if name in seen:
            problems.append(f"duplicate report: {name}")
            continue
        seen[name] = suite
        if name not in inventory:
            problems.append(f"suite is not in the inventory: {name}")
            continue
        if suite["cases"] != suite["tests"]:
            problems.append(f"report body and totals disagree: {name} lists {suite['cases']} of {suite['tests']} cases")
        if suite["executed"] != inventory[name]:
            problems.append(f"executed case count differs: {name} executed {suite['executed']}, expected {inventory[name]}")
        for field in ("failures", "errors", "skipped"):
            if suite[field]:
                problems.append(f"{field}: {name} has {suite[field]}")
    missing = sorted(set(inventory) - set(seen))
    problems.extend(f"required suite left no report: {name}" for name in missing)
    totals = {field: sum(suite[field] for suite in suites) for field in FIELDS}
    if totals["tests"] == 0:
        problems.append("no test was executed")
    return totals, missing, problems


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reports", default="build/test-results/test")
    parser.add_argument("--inventory", default=str(INVENTORY))
    parser.add_argument("--output", default="build/acp-contract-qualification/summary.json")
    options = parser.parse_args(arguments)
    inventory = load_inventory(options.inventory)
    suites = read_reports(options.reports)
    totals, missing, problems = evaluate(suites, inventory)
    record = {
        "schemaVersion": 2,
        "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, cwd=REPOSITORY).strip(),
        "requiredLiveHost": True,
        "totals": totals,
        "requiredSuites": len(inventory),
        "requiredCases": sum(inventory.values()),
        "missingRequiredSuites": missing,
        "problems": problems,
        "suites": suites,
        "realAgentQualified": False,
        "releaseQualified": False,
    }
    output = pathlib.Path(options.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"totals": totals, "missingRequiredSuites": missing, "problems": problems}))
    if problems:
        print("required containment contract qualification has missing, partly executed, failed or skipped tests",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
