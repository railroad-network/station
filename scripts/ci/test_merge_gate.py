import json
import os
import pathlib
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOWS = HERE.parents[1] / ".github" / "workflows"


class Gate(unittest.TestCase):
    def gate(self, results, may_skip="", event="pull_request", base="main"):
        if isinstance(results, dict):
            results = json.dumps({job: {"result": r} for job, r in results.items()})
        env = {
            "PATH": os.environ["PATH"],
            "RESULTS": results,
            "MAY_SKIP": may_skip,
            "GITHUB_EVENT_NAME": event,
            "GITHUB_BASE_REF": base,
        }
        return subprocess.run(
            ["bash", str(HERE / "gate.sh")], env=env, capture_output=True, text=True
        )

    def assert_green(self, *args, **kwargs):
        run = self.gate(*args, **kwargs)
        self.assertEqual(run.returncode, 0, run.stderr)

    def assert_red(self, *args, says, **kwargs):
        run = self.gate(*args, **kwargs)
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertIn(says, run.stderr)

    def test_every_job_succeeded(self):
        self.assert_green({"clippy": "success", "test": "success"})

    def test_a_job_may_skip_only_with_a_stated_reason(self):
        results = {"test": "success", "fuzz-smoke": "skipped"}
        self.assert_green(results, may_skip="fuzz-smoke")
        self.assert_red(results, says="fuzz-smoke: skipped")

    def test_a_reason_covers_only_the_job_it_names(self):
        results = {"test": "success", "fuzz": "skipped"}
        self.assert_red(results, may_skip="fuzz-smoke", says="fuzz: skipped")

    def test_a_reason_to_skip_does_not_excuse_a_failure(self):
        results = {"test": "success", "fuzz-smoke": "failure"}
        self.assert_red(results, may_skip="fuzz-smoke", says="fuzz-smoke: failure")

    def test_a_failed_or_cancelled_job(self):
        for result in ("failure", "cancelled"):
            with self.subTest(result):
                results = {"clippy": "success", "test": result}
                self.assert_red(results, says=f"test: {result}")

    def test_no_results_at_all(self):
        for results in ("", "{}", "null", "not json"):
            with self.subTest(results):
                self.assert_red(results, says="no job results")

    def test_a_pull_request_against_another_branch(self):
        results = {"test": "success"}
        for base in ("feature", "main-2", ""):
            with self.subTest(base):
                self.assert_red(results, base=base, says="push one commit")

    def test_runs_that_are_not_pull_requests_have_no_base(self):
        for event in ("push", "schedule", "workflow_dispatch"):
            with self.subTest(event):
                self.assert_green({"test": "success"}, event=event, base="")


CI = """
on:
  push:
    branches: [main]
  pull_request:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: "true"
  gate:
    if: always()
    needs: [test]
    runs-on: ubuntu-latest
    steps:
      - run: "true"
"""


class Checker(unittest.TestCase):
    def check(self, **files):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in {"ci.yml": CI, **files}.items():
                (pathlib.Path(tmp) / name).write_text(textwrap.dedent(text))
            return self.run_checker(tmp)

    def run_checker(self, directory):
        return subprocess.run(
            [sys.executable, str(HERE / "check-workflows.py"), str(directory)],
            capture_output=True,
            text=True,
        )

    def assert_passes(self, **files):
        run = self.check(**files)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def assert_fails(self, says, **files):
        run = self.check(**files)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn(says, run.stdout)

    def with_job(self, job):
        return CI.replace("  gate:\n", textwrap.indent(textwrap.dedent(job), "  ") + "  gate:\n")

    def test_the_repository_workflows_pass(self):
        run = self.run_checker(WORKFLOWS)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_a_minimal_gated_workflow_passes(self):
        self.assert_passes()

    def test_a_job_outside_the_gate(self):
        ci = self.with_job("lint:\n  runs-on: ubuntu-latest\n")
        self.assert_fails("`lint` is not in gate.needs", **{"ci.yml": ci})

    def test_a_job_that_cannot_run_on_a_pull_request_may_stay_outside(self):
        for condition in (
            "github.event_name != 'pull_request'",
            "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'",
            "${{ github.event_name == 'push' }}",
        ):
            with self.subTest(condition):
                ci = self.with_job(f"deep:\n  if: {condition}\n  runs-on: ubuntu-latest\n")
                self.assert_passes(**{"ci.yml": ci})

    def test_a_condition_that_can_be_true_on_a_pull_request_does_not_excuse_a_job(self):
        for condition in (
            "github.event_name == 'pull_request'",
            "github.event_name != 'push'",
            "needs.changes.outputs.fuzz == 'true' || github.event_name != 'pull_request'",
            "github.event_name == 'schedule' || always()",
        ):
            with self.subTest(condition):
                ci = self.with_job(f"deep:\n  if: {condition}\n  runs-on: ubuntu-latest\n")
                self.assert_fails("`deep` is not in gate.needs", **{"ci.yml": ci})

    def test_no_gate_job(self):
        ci = CI.split("  gate:\n")[0]
        self.assert_fails("no `gate` job", **{"ci.yml": ci})

    def test_a_gate_that_can_be_skipped(self):
        for line in ("    if: '!cancelled()'\n", ""):
            with self.subTest(line):
                ci = CI.replace("    if: always()\n", line)
                self.assert_fails("if: always()", **{"ci.yml": ci})

    def test_another_workflow_with_a_pull_request_trigger(self):
        for trigger in (
            "on: pull_request",
            "on: [push, pull_request]",
            "on:\n  pull_request:\n    paths: ['docs/**']",
            "on:\n  pull_request_target:",
        ):
            for name in ("l10n.yml", "l10n.yaml"):
                with self.subTest(trigger=trigger, name=name):
                    text = f"{trigger}\njobs: {{}}\n"
                    self.assert_fails(f"{name}: has a pull_request trigger", **{name: text})

    def test_pull_request_target_in_the_gated_workflow(self):
        for on in ("  pull_request:\n  pull_request_target:\n", "  pull_request_target:\n"):
            with self.subTest(on):
                ci = CI.replace("  pull_request:\n", on)
                self.assert_fails("ci.yml: has a pull_request_target trigger", **{"ci.yml": ci})

    def test_another_workflow_without_one_passes(self):
        self.assert_passes(**{"audit.yml": "on:\n  workflow_dispatch:\njobs: {}\n"})

    def test_continue_on_error_on_a_job(self):
        ci = CI.replace("  test:\n", "  test:\n    continue-on-error: true\n")
        self.assert_fails("`test` uses continue-on-error", **{"ci.yml": ci})

    def test_continue_on_error_on_a_step(self):
        ci = CI.replace('      - run: "true"\n  gate:', '      - run: "true"\n        continue-on-error: true\n  gate:')
        self.assert_fails("`test` uses continue-on-error", **{"ci.yml": ci})

    def test_continue_on_error_in_another_workflow(self):
        text = "on: workflow_dispatch\njobs:\n  fuzz:\n    continue-on-error: true\n"
        self.assert_fails("audit.yml: job `fuzz` uses continue-on-error", **{"audit.yml": text})


if __name__ == "__main__":
    unittest.main()
