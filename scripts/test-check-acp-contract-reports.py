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

INVENTORY = {"decompengine.acp.FirstTest": 3, "decompengine.acp.SecondTest": 2, "decompengine.agent.ThirdTest": 1}


def write_report(directory, name, executed, skipped=0, failures=0, errors=0, declared=None):
    cases = ['<testcase name="case %d" classname="%s"/>' % (index, name) for index in range(executed)]
    cases += ['<testcase name="skipped %d" classname="%s"><skipped/></testcase>' % (index, name) for index in range(skipped)]
    total = executed + skipped if declared is None else declared
    (Path(directory) / f"TEST-{name}.xml").write_text(
        '<testsuite name="%s" tests="%d" skipped="%d" failures="%d" errors="%d">%s</testsuite>'
        % (name, total, skipped, failures, errors, "".join(cases)), encoding="utf-8")


def setUpModule():
    # A clean checkout has no build directory yet; the fixtures stay inside the repository.
    SCRATCH.mkdir(parents=True, exist_ok=True)


class ReportControls(unittest.TestCase):
    def evaluate(self, populate):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            populate(directory)
            return CHECK.evaluate(CHECK.read_reports(directory), INVENTORY)

    def complete(self, directory, without=(), override=None):
        for name, count in INVENTORY.items():
            if name in without:
                continue
            write_report(directory, name, **({"executed": count} | ((override or {}).get(name, {}))))

    def test_complete_reports_qualify(self):
        totals, missing, problems = self.evaluate(self.complete)
        self.assertEqual({"tests": 6, "failures": 0, "errors": 0, "skipped": 0}, totals)
        self.assertEqual([], missing)
        self.assertEqual([], problems)

    def test_missing_suite_is_refused_by_name(self):
        _, missing, problems = self.evaluate(lambda d: self.complete(d, without={"decompengine.acp.SecondTest"}))
        self.assertEqual(["decompengine.acp.SecondTest"], missing)
        self.assertEqual(["required suite left no report: decompengine.acp.SecondTest"], problems)

    def test_partly_executed_suite_is_refused(self):
        # One executed case used to be enough for a listed suite.
        _, missing, problems = self.evaluate(
            lambda d: self.complete(d, override={"decompengine.acp.FirstTest": {"executed": 1}}))
        self.assertEqual([], missing)
        self.assertEqual(["executed case count differs: decompengine.acp.FirstTest executed 1, expected 3"], problems)

    def test_skipped_case_counts_as_not_executed(self):
        _, _, problems = self.evaluate(
            lambda d: self.complete(d, override={"decompengine.acp.FirstTest": {"executed": 2, "skipped": 1}}))
        self.assertEqual([
            "executed case count differs: decompengine.acp.FirstTest executed 2, expected 3",
            "skipped: decompengine.acp.FirstTest has 1",
        ], problems)

    def test_additional_case_requires_an_inventory_update(self):
        _, _, problems = self.evaluate(
            lambda d: self.complete(d, override={"decompengine.agent.ThirdTest": {"executed": 2}}))
        self.assertEqual(["executed case count differs: decompengine.agent.ThirdTest executed 2, expected 1"], problems)

    def test_failures_and_errors_are_refused(self):
        _, _, problems = self.evaluate(lambda d: self.complete(d, override={
            "decompengine.acp.FirstTest": {"executed": 3, "failures": 1},
            "decompengine.acp.SecondTest": {"executed": 2, "errors": 2},
        }))
        self.assertEqual(["failures: decompengine.acp.FirstTest has 1", "errors: decompengine.acp.SecondTest has 2"], problems)

    def test_unlisted_and_foreign_suites_are_refused(self):
        def populate(directory):
            self.complete(directory)
            write_report(directory, "decompengine.acp.NewUnlistedTest", 4)
            write_report(directory, "decompengine.web.ForeignTest", 1)
        _, _, problems = self.evaluate(populate)
        self.assertEqual([
            "suite is not in the inventory: decompengine.acp.NewUnlistedTest",
            "unexpected report outside the containment packages: decompengine.web.ForeignTest",
        ], problems)

    def test_totals_that_disagree_with_the_report_body_are_refused(self):
        _, _, problems = self.evaluate(
            lambda d: self.complete(d, override={"decompengine.acp.SecondTest": {"executed": 2, "declared": 5}}))
        self.assertEqual(["report body and totals disagree: decompengine.acp.SecondTest lists 2 of 5 cases"], problems)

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
            inventory.write_text(json.dumps({"schemaVersion": 1, "suites": INVENTORY}), encoding="utf-8")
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
                {"schemaVersion": 2, "suites": INVENTORY},
                {"schemaVersion": 1, "suites": {}},
                {"schemaVersion": 1, "suites": {"decompengine.acp.FirstTest": 0}},
                {"schemaVersion": 1, "suites": {"decompengine.acp.FirstTest": True}},
                {"schemaVersion": 1, "suites": {"decompengine.web.ForeignTest": 1}},
            ):
                path.write_text(json.dumps(document), encoding="utf-8")
                with self.assertRaises(ValueError):
                    CHECK.load_inventory(path)


class RepositoryInventory(unittest.TestCase):
    """The checked-in inventory must name every containment test class that exists, and only those."""

    def test_inventory_names_exactly_the_test_classes_in_the_containment_packages(self):
        inventory = CHECK.load_inventory()
        declared = set()
        for package in ("acp", "agent"):
            for source in sorted((REPOSITORY / "src/test/kotlin/decompengine" / package).glob("*.kt")):
                text = source.read_text(encoding="utf-8")
                if not re.search(r"^\s*@(Test|ParameterizedTest|TestFactory|RepeatedTest)\b", text, re.MULTILINE):
                    continue
                for name in re.findall(r"^(?:internal |private |public )?class (\w+)", text, re.MULTILINE):
                    if name.endswith("Test"):
                        declared.add(f"decompengine.{package}.{name}")
        self.assertEqual(sorted(declared), sorted(inventory))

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
