#!/usr/bin/env python3
"""Offline controls for the containment contract report check. No Gradle, sandbox or network is used."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import tempfile
import unittest

REPOSITORY = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("check_acp_contract_reports", REPOSITORY / "scripts/check-acp-contract-reports.py")
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

SCRATCH = REPOSITORY / "build"

FIRST, SECOND, THIRD = "decompengine.acp.FirstTest", "decompengine.acp.SecondTest", "decompengine.agent.ThirdTest"
INVENTORY = {FIRST: ["a()", "b()", "c()"], SECOND: ["a()", "b()"], THIRD: ["a()"]}


def write_report(directory, name, cases, outcomes=None, classname=None, **declared):
    """`outcomes` gives a case the element failure, error or skipped. The totals follow the body unless declared."""
    outcomes = outcomes or {}
    body = "".join('<testcase name="%s" classname="%s">%s</testcase>'
                   % (case, classname or name, f"<{outcomes[case]}/>" if case in outcomes else "") for case in cases)
    found = list(outcomes.values())
    totals = {"tests": len(cases), "skipped": found.count("skipped"), "failures": found.count("failure"),
              "errors": found.count("error")} | declared
    (Path(directory) / f"TEST-{name}.xml").write_text(
        '<testsuite name="%s" %s>%s</testsuite>' % (name, " ".join(f'{key}="{value}"' for key, value in totals.items()), body),
        encoding="utf-8")


def setUpModule():
    # A clean checkout has no build directory yet; the fixtures stay inside the repository.
    SCRATCH.mkdir(parents=True, exist_ok=True)


class ReportControls(unittest.TestCase):
    def evaluate(self, populate):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            populate(directory)
            return CHECK.evaluate(CHECK.read_reports(directory), INVENTORY)

    def complete(self, directory, without=(), override=None):
        for name, cases in INVENTORY.items():
            if name not in without:
                write_report(directory, name, **({"cases": cases} | (override or {}).get(name, {})))

    def problems(self, name, **report):
        return self.evaluate(lambda directory: self.complete(directory, override={name: report}))[2]

    def test_complete_reports_qualify(self):
        totals, missing, problems = self.evaluate(self.complete)
        self.assertEqual({"tests": 6, "failures": 0, "errors": 0, "skipped": 0}, totals)
        self.assertEqual([], missing)
        self.assertEqual([], problems)

    def test_missing_suite_is_refused_by_name(self):
        _, missing, problems = self.evaluate(lambda d: self.complete(d, without={SECOND}))
        self.assertEqual([SECOND], missing)
        self.assertEqual([f"required suite left no report: {SECOND}"], problems)

    def test_partly_executed_suite_is_refused(self):
        # One executed case used to be enough for a listed suite.
        self.assertEqual([f"required case was not executed: {FIRST} b()", f"required case was not executed: {FIRST} c()"],
                         self.problems(FIRST, cases=["a()"]))

    def test_another_case_cannot_stand_in_for_a_required_one(self):
        # The number of cases is right in both reports.
        self.assertEqual([f"case reported more than once: {FIRST} a()", f"required case was not executed: {FIRST} b()"],
                         self.problems(FIRST, cases=["a()", "a()", "c()"]))
        self.assertEqual([f"required case was not executed: {FIRST} b()", f"case is not in the inventory: {FIRST} other()"],
                         self.problems(FIRST, cases=["a()", "other()", "c()"]))

    def test_skipped_case_counts_as_not_executed(self):
        self.assertEqual([f"required case was not executed: {FIRST} b()", f"skipped: {FIRST} has 1"],
                         self.problems(FIRST, outcomes={"b()": "skipped"}))

    def test_additional_case_requires_an_inventory_update(self):
        self.assertEqual([f"case is not in the inventory: {THIRD} b()"], self.problems(THIRD, cases=["a()", "b()"]))

    def test_failures_and_errors_are_refused(self):
        self.assertEqual([f"failures: {FIRST} has 1"], self.problems(FIRST, outcomes={"a()": "failure"}))
        self.assertEqual([f"errors: {SECOND} has 2"], self.problems(SECOND, outcomes={"a()": "error", "b()": "error"}))

    def test_a_report_that_contradicts_itself_is_refused(self):
        disagree = "report body and totals disagree"
        self.assertEqual([f"{disagree}: {SECOND} has 2 tests, declares 5"], self.problems(SECOND, tests=5))
        self.assertEqual([f"{disagree}: {FIRST} has 1 failures, declares 0", f"failures: {FIRST} has 1"],
                         self.problems(FIRST, outcomes={"a()": "failure"}, failures=0))
        self.assertEqual([f"{disagree}: {FIRST} has 0 errors, declares 1", f"errors: {FIRST} has 1"], self.problems(FIRST, errors=1))
        self.assertEqual([f"cases of another class: {FIRST} has 3"], self.problems(FIRST, classname=SECOND))

    def test_unlisted_and_foreign_suites_are_refused(self):
        def populate(directory):
            self.complete(directory)
            write_report(directory, "decompengine.acp.NewUnlistedTest", ["a()"])
            write_report(directory, "decompengine.web.ForeignTest", ["a()"])
        _, _, problems = self.evaluate(populate)
        self.assertEqual([
            "suite is not in the inventory: decompengine.acp.NewUnlistedTest",
            "unexpected report outside the containment packages: decompengine.web.ForeignTest",
        ], problems)

    def test_empty_report_directory_is_refused(self):
        totals, missing, problems = self.evaluate(lambda d: None)
        self.assertEqual(0, totals["tests"])
        self.assertEqual(sorted(INVENTORY), missing)
        self.assertEqual("no test was executed", problems[-1])

    def test_main_writes_the_summary_and_exits_nonzero_on_a_problem(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            inventory = Path(directory) / "inventory.json"
            inventory.write_text(json.dumps({"schemaVersion": 2, "suites": INVENTORY}), encoding="utf-8")
            summary = Path(directory) / "out/summary.json"
            arguments = ["--reports", str(reports), "--inventory", str(inventory), "--output", str(summary)]
            self.complete(reports)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(0, CHECK.main(arguments))
            self.assertEqual([], json.loads(summary.read_text(encoding="utf-8"))["problems"])
            (reports / "TEST-decompengine.acp.SecondTest.xml").unlink()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as refusal:
                self.assertEqual(1, CHECK.main(arguments))
            self.assertIn("missing, partly executed, failed or skipped", refusal.getvalue())
            record = json.loads(summary.read_text(encoding="utf-8"))
            self.assertEqual(["decompengine.acp.SecondTest"], record["missingRequiredSuites"])
            self.assertEqual(3, record["requiredSuites"])
            self.assertEqual(6, record["requiredCases"])

    def test_malformed_inventories_are_refused(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path = Path(directory) / "inventory.json"
            for document in (
                {"schemaVersion": 1, "suites": INVENTORY},
                {"schemaVersion": 2, "suites": {}},
                {"schemaVersion": 2, "suites": {FIRST: 3}},
                {"schemaVersion": 2, "suites": {FIRST: []}},
                {"schemaVersion": 2, "suites": {FIRST: ["a()", "a()"]}},
                {"schemaVersion": 2, "suites": {FIRST: [""]}},
                {"schemaVersion": 2, "suites": {"decompengine.web.ForeignTest": ["a()"]}},
            ):
                path.write_text(json.dumps(document), encoding="utf-8")
                with self.assertRaises(ValueError):
                    CHECK.load_inventory(path)


class RepositoryInventory(unittest.TestCase):
    """The checked-in inventory must name every containment test class and case that exists, and only those."""

    def test_inventory_names_exactly_the_cases_in_the_containment_packages(self):
        declared = {}
        for package in ("acp", "agent"):
            for source in sorted((REPOSITORY / "src/test/kotlin/decompengine" / package).glob("*.kt")):
                text = source.read_text(encoding="utf-8")
                # Only plain cases have a fixed name. Anything else needs a rule of its own here first.
                self.assertIsNone(re.search(r"@(ParameterizedTest|TestFactory|RepeatedTest|DisplayName)\b", text), source.name)
                cases = re.findall(r"^\s*@Test\b(?:\s*@\w+(?:\([^)]*\))?)*\s*(?:internal |public )?fun (`[^`]+`|\w+)\(\)", text, re.MULTILINE)
                self.assertEqual(len(re.findall(r"^\s*@Test\b", text, re.MULTILINE)), len(cases), source.name)
                classes = [name for name in re.findall(r"^(?:internal |public )?class (\w+)", text, re.MULTILINE) if name.endswith("Test")]
                if cases:
                    self.assertEqual(1, len(classes), source.name)
                    declared[f"decompengine.{package}.{classes[0]}"] = sorted(case.strip("`") + "()" for case in cases)
        self.assertEqual(declared, {name: sorted(cases) for name, cases in CHECK.load_inventory().items()})

    def test_validation_script_uses_the_check_and_keeps_its_required_host_rules(self):
        script = (REPOSITORY / "scripts/validate-acp-contract.sh").read_text(encoding="utf-8")
        self.assertIn("export DECOMP_REQUIRE_LIVE_ACP_CONTRACT=1", script)
        self.assertIn("--exclude-task :gccCompilerEnginePlanningIsolated", script)
        self.assertIn("python3 -B scripts/test-check-acp-contract-reports.py", script)
        self.assertIn("python3 -B scripts/check-acp-contract-reports.py", script)
        self.assertLess(script.index("test-check-acp-contract-reports.py"), script.index("./gradlew"))
        self.assertLess(script.index("./gradlew"), script.index("scripts/check-acp-contract-reports.py"))


if __name__ == "__main__":
    unittest.main()
