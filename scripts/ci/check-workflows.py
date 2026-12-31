#!/usr/bin/env python3
import pathlib
import re
import sys

import yaml

_OTHER_EVENT = r"github\.event_name == '(push|schedule|workflow_dispatch)'"
NEVER_TRUE_ON_PULL_REQUEST = re.compile(
    rf"github\.event_name != 'pull_request'|{_OTHER_EVENT}( \|\| {_OTHER_EVENT})*"
)


def triggers(workflow):
    # YAML 1.1 reads a bare `on:` key as the boolean true.
    on = workflow.get("on", workflow.get(True))
    return {on} if isinstance(on, str) else set(on or ())


def cannot_run_on_pull_request(job):
    condition = str(job.get("if", "")).strip()
    condition = condition.removeprefix("${{").removesuffix("}}").strip()
    return NEVER_TRUE_ON_PULL_REQUEST.fullmatch(condition) is not None


def check_gate(jobs):
    gate = jobs.get("gate")
    if gate is None:
        yield "ci.yml: there is no `gate` job"
        return
    if str(gate.get("if")) not in ("always()", "${{ always() }}"):
        yield "ci.yml: the gate needs `if: always()`; a skipped gate counts as passing"
    needs = gate.get("needs", [])
    needs = {needs} if isinstance(needs, str) else set(needs)
    for name, job in jobs.items():
        if name != "gate" and name not in needs and not cannot_run_on_pull_request(job):
            yield f"ci.yml: job `{name}` is not in gate.needs"


def check(directory):
    paths = sorted([*directory.glob("*.yml"), *directory.glob("*.yaml")])
    if directory / "ci.yml" not in paths:
        yield f"{directory}: there is no ci.yml"
    for path in paths:
        workflow = yaml.safe_load(path.read_text())
        jobs = workflow.get("jobs") or {}
        if path.name == "ci.yml":
            yield from check_gate(jobs)
            if "pull_request_target" in triggers(workflow):
                yield "ci.yml: has a pull_request_target trigger; the gate only checks the base of a pull_request run"
        elif triggers(workflow) & {"pull_request", "pull_request_target"}:
            yield f"{path.name}: has a pull_request trigger; only ci.yml may, so the gate sees every job"
        for name, job in jobs.items():
            if any("continue-on-error" in part for part in [job, *job.get("steps", [])]):
                yield f"{path.name}: job `{name}` uses continue-on-error, which hides a failure from the gate"


def main():
    directory = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".github/workflows")
    problems = list(check(directory))
    print("\n".join(problems) or "workflows ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
