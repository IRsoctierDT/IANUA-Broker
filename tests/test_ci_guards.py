# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Guard: CI configuration that GitHub only rejects at run time.

Each invariant here once turned the pipeline red with nothing wrong in the code,
and each failure surfaced only after the change had merged or the PR had run:

* **One CodeQL Action release.** Every step that uses ``github/codeql-action``
  must run the same release, or CodeQL fails the run with "Loaded a
  configuration file for version X, but running version Y". Dependabot used to
  bump ``init``, ``analyze`` and ``upload-sarif`` in separate PRs, so each PR
  was red on its own and ``main`` went red between merges (#171 had to bump
  init and analyze by hand; the same split recurred for 4.39.4 and 4.39.5).
* **Dependabot moves them together.** The ``github-actions`` update must group
  every CodeQL sub-action, so the first invariant holds for automated bumps.
* **GitHub Advanced Security jobs are gated on visibility.** Code scanning
  upload and dependency review are unavailable on a private personal
  repository, where every run fails. Such jobs must carry the repository's
  single convention, ``if: github.event.repository.visibility == 'public'``,
  so they skip (neutral) while private and self-activate when public.
* **No ``pull_request_target``.** GitHub blocks that trigger on public
  repositories by default, and the run fails at startup with zero jobs
  ("GitHub restricts `pull_request_target` on public repositories by
  default"). ``pr-title.yml`` hit this the moment the repository went public.
  The trigger runs with the base repository's token on fork-PR events, so
  workflows use ``pull_request`` with a read-only token instead.
* **CodeQL runs least-privileged.** ``codeql.yml`` analyzes code a pull request
  controls, so its token is scoped down: nothing at workflow level, only
  ``security-events: write`` + ``contents: read`` on the job, no credentials
  left in the checkout, a bounded runtime, and the ``security-extended`` suite.
  Each is one deleted line away from silently reverting to a wider default.
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import pytest
import yaml

_ROOT = Path(__file__).resolve().parent.parent
_WORKFLOW_DIR = _ROOT / ".github" / "workflows"
_DEPENDABOT = _ROOT / ".github" / "dependabot.yml"

_CODEQL_ACTION = "github/codeql-action"
# Actions that need GitHub Advanced Security (free on public repositories only).
_GHAS_ACTIONS = (f"{_CODEQL_ACTION}/", "actions/dependency-review-action")
_PUBLIC_GUARD = "github.event.repository.visibility == 'public'"

# A live ``uses:`` line for a CodeQL sub-action: ref, SHA and release comment.
_CODEQL_USES = re.compile(
    r"^\s*(?:-\s+)?uses:\s*(?P<name>github/codeql-action/[\w./-]+)@(?P<sha>\S+)"
    r"\s*(?:#\s*(?P<version>\S+))?\s*$"
)


def _workflows() -> list[Path]:
    return sorted(p for p in _WORKFLOW_DIR.iterdir() if p.suffix in {".yml", ".yaml"})


def _codeql_pins(text: str) -> list[tuple[str, str, str | None]]:
    """``(name, sha, version comment)`` for each CodeQL sub-action a workflow uses."""
    return [
        (m["name"], m["sha"], m["version"])
        for m in map(_CODEQL_USES.match, text.splitlines())
        if m is not None
    ]


def _all_codeql_pins() -> dict[str, list[tuple[str, str, str | None]]]:
    found = {wf.name: _codeql_pins(wf.read_text(encoding="utf-8")) for wf in _workflows()}
    return {name: pins for name, pins in found.items() if pins}


def _releases(pins: list[tuple[str, str, str | None]]) -> set[tuple[str, str | None]]:
    """The distinct ``(sha, version)`` releases a set of pins resolves to."""
    return {(sha, version) for _, sha, version in pins}


def _is_public_guard(condition: object) -> bool:
    """True only for the bare visibility guard, with or without ``${{ }}``."""
    if not isinstance(condition, str):
        return False
    expr = condition.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()
    return " ".join(expr.split()) == _PUBLIC_GUARD


def _step_uses(job: dict[str, Any]) -> list[str]:
    steps = job.get("steps") or []
    return [s["uses"] for s in steps if isinstance(s, dict) and isinstance(s.get("uses"), str)]


def _ghas_jobs() -> list[tuple[str, str, dict[str, Any]]]:
    """Every ``(workflow, job id, job)`` with a step that needs Advanced Security."""
    out: list[tuple[str, str, dict[str, Any]]] = []
    for wf in _workflows():
        data = yaml.safe_load(wf.read_text(encoding="utf-8")) or {}
        for job_id, job in (data.get("jobs") or {}).items():
            if isinstance(job, dict) and any(
                ref.startswith(_GHAS_ACTIONS) for ref in _step_uses(job)
            ):
                out.append((wf.name, job_id, job))
    return out


def _codeql_group_patterns() -> list[list[str]]:
    """Pattern lists of every group on the github-actions Dependabot update."""
    data = yaml.safe_load(_DEPENDABOT.read_text(encoding="utf-8"))
    groups: list[list[str]] = []
    for update in data.get("updates") or []:
        if update.get("package-ecosystem") != "github-actions":
            continue
        for group in (update.get("groups") or {}).values():
            groups.append(list(group.get("patterns") or []))
    return groups


def _grouped_together(names: set[str], groups: list[list[str]]) -> bool:
    """True if one group's patterns match every name (Dependabot ``*`` globs)."""
    return any(all(any(fnmatchcase(n, p) for p in patterns) for n in names) for patterns in groups)


# --- invariant 1: one CodeQL Action release across the repository -----------


def test_codeql_action_is_used() -> None:
    # Fail closed: if the steps were renamed or moved, the guards below must not
    # pass vacuously.
    assert _all_codeql_pins(), f"no {_CODEQL_ACTION} steps found under {_WORKFLOW_DIR}"


def test_every_codeql_step_runs_one_release() -> None:
    pins = _all_codeql_pins()
    releases = _releases([p for wf_pins in pins.values() for p in wf_pins])
    assert len(releases) == 1, (
        f"every {_CODEQL_ACTION} step must be pinned to the same commit and "
        f"'# vX.Y.Z' release, or CodeQL fails the run on a version mismatch; found "
        f"{sorted(releases, key=str)} in {pins}"
    )


def test_release_check_detects_a_split_bump() -> None:
    # The shape Dependabot produced before the group: init bumped, analyze not.
    text = (
        f"      - uses: {_CODEQL_ACTION}/init@{'a' * 40} # v4.39.5\n"
        f"      - uses: {_CODEQL_ACTION}/analyze@{'b' * 40} # v4.39.4\n"
        f"      #  uses: {_CODEQL_ACTION}/autobuild@{'c' * 40} # v1.0.0  (commented out)\n"
    )
    pins = _codeql_pins(text)
    assert [name for name, _, _ in pins] == [
        f"{_CODEQL_ACTION}/init",
        f"{_CODEQL_ACTION}/analyze",
    ]
    assert len(_releases(pins)) == 2


def test_release_check_detects_same_comment_different_commit() -> None:
    # A re-pointed SHA under an unchanged comment is still two releases.
    text = (
        f"  - uses: {_CODEQL_ACTION}/init@{'a' * 40} # v4.39.5\n"
        f"  - uses: {_CODEQL_ACTION}/analyze@{'b' * 40} # v4.39.5\n"
    )
    assert len(_releases(_codeql_pins(text))) == 2


# --- invariant 2: Dependabot bumps every CodeQL sub-action in one PR ----------


def test_dependabot_groups_every_codeql_sub_action() -> None:
    names = {name for pins in _all_codeql_pins().values() for name, _, _ in pins}
    groups = _codeql_group_patterns()
    assert _grouped_together(names, groups), (
        f"{_DEPENDABOT.relative_to(_ROOT)}: the github-actions update needs one "
        f"group whose patterns match all of {sorted(names)}, so Dependabot bumps "
        f"them in a single PR; groups found: {groups}"
    )


@pytest.mark.parametrize(
    ("groups", "expected"),
    [
        ([["github/codeql-action*"]], True),
        ([["github/codeql-action/*"]], True),
        ([["github/codeql-action/init", "github/codeql-action/analyze"]], True),
        ([], False),  # no group: one PR per sub-action
        ([["github/codeql-action/init"]], False),  # analyze left out
        # Split across two groups is still two PRs.
        ([["github/codeql-action/init"], ["github/codeql-action/analyze"]], False),
        ([["GitHub/CodeQL-Action*"]], False),  # case matters
        ([["actions/*"]], False),
    ],
)
def test_grouping_check(groups: list[list[str]], expected: bool) -> None:
    names = {f"{_CODEQL_ACTION}/init", f"{_CODEQL_ACTION}/analyze"}
    assert _grouped_together(names, groups) is expected


# --- invariant 3: Advanced Security jobs skip while the repository is private --


def test_ghas_jobs_are_found() -> None:
    # Fail closed, as above: codeql.yml, mcpscan.yml and dependency-review.yml.
    assert _ghas_jobs(), "no job using an Advanced Security action was found"


@pytest.mark.parametrize(
    ("workflow", "job_id", "job"),
    [pytest.param(wf, job_id, job, id=f"{wf}:{job_id}") for wf, job_id, job in _ghas_jobs()],
)
def test_ghas_job_is_gated_on_public_visibility(
    workflow: str, job_id: str, job: dict[str, Any]
) -> None:
    assert _is_public_guard(job.get("if")), (
        f"{workflow} job '{job_id}' uses an Advanced Security action and fails on "
        f"a private repository; gate it with `if: {_PUBLIC_GUARD}` "
        f"(found: {job.get('if')!r})"
    )


@pytest.mark.parametrize(
    "condition",
    [
        _PUBLIC_GUARD,
        f"${{{{ {_PUBLIC_GUARD} }}}}",
        f"  ${{{{{_PUBLIC_GUARD}}}}}  ",
        "github.event.repository.visibility  ==  'public'",
    ],
)
def test_public_guard_is_accepted(condition: str) -> None:
    assert _is_public_guard(condition)


@pytest.mark.parametrize(
    "condition",
    [
        None,  # ungated: red on every private-repo run
        "",
        "always()",
        "github.event.repository.visibility != 'public'",
        "github.event.repository.visibility == 'private'",
        f"{_PUBLIC_GUARD} || always()",  # guard defeated
        f"always() || {_PUBLIC_GUARD}",
        "github.event.repository.private == false",  # not the repo's convention
        True,
    ],
)
def test_other_conditions_are_rejected(condition: object) -> None:
    assert not _is_public_guard(condition)


# --- invariant 4: no pull_request_target (blocked on public repositories) ----

_FORBIDDEN_TRIGGER = "pull_request_target"


def _triggers(workflow: dict[Any, Any]) -> set[str]:
    """Event names a parsed workflow listens to, in any of the three YAML forms."""
    # YAML 1.1 (PyYAML) reads a bare ``on:`` key as boolean True.
    on = workflow.get("on", workflow.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(event) for event in on}
    if isinstance(on, dict):
        return {str(event) for event in on}
    return set()


@pytest.mark.parametrize("workflow", _workflows(), ids=lambda p: p.name)
def test_workflow_has_triggers(workflow: Path) -> None:
    # Fail closed: a parse that finds no trigger would pass the check below vacuously.
    assert _triggers(yaml.safe_load(workflow.read_text(encoding="utf-8")) or {}), (
        f"{workflow.name}: no `on:` triggers found"
    )


@pytest.mark.parametrize("workflow", _workflows(), ids=lambda p: p.name)
def test_no_workflow_uses_pull_request_target(workflow: Path) -> None:
    triggers = _triggers(yaml.safe_load(workflow.read_text(encoding="utf-8")) or {})
    assert _FORBIDDEN_TRIGGER not in triggers, (
        f"{workflow.name}: `{_FORBIDDEN_TRIGGER}` is blocked on public repositories "
        f"by default (the run fails at startup) and runs with the base repository's "
        f"token on fork-PR events; use `pull_request` instead"
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("on: pull_request_target\n", {"pull_request_target"}),
        ("on: [push, pull_request_target]\n", {"push", "pull_request_target"}),
        ("on:\n  pull_request_target:\n    types: [opened]\n", {"pull_request_target"}),
        ("'on':\n  pull_request:\n    types: [opened]\n", {"pull_request"}),
        ("on:\n  push:\n  schedule:\n    - cron: '0 0 * * 1'\n", {"push", "schedule"}),
        ("name: no triggers\n", set()),
    ],
)
def test_trigger_parsing_covers_every_form(text: str, expected: set[str]) -> None:
    assert _triggers(yaml.safe_load(text)) == expected


# --- invariant 5: the CodeQL workflow is least-privileged and bounded --------

_CODEQL_WORKFLOW = _WORKFLOW_DIR / "codeql.yml"
_CODEQL_JOB_PERMISSIONS = {"security-events": "write", "contents": "read"}
_CODEQL_QUERY_SUITE = "security-extended"


def _codeql_workflow() -> dict[Any, Any]:
    data = yaml.safe_load(_CODEQL_WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{_CODEQL_WORKFLOW.name}: not a YAML mapping"
    return data


def _codeql_jobs() -> list[tuple[str, dict[str, Any]]]:
    jobs = _codeql_workflow().get("jobs") or {}
    return [(job_id, job) for job_id, job in jobs.items() if isinstance(job, dict)]


def _steps_using(job: dict[str, Any], prefix: str) -> list[dict[str, Any]]:
    return [
        s
        for s in job.get("steps") or []
        if isinstance(s, dict) and str(s.get("uses", "")).startswith(prefix)
    ]


def test_codeql_workflow_has_jobs() -> None:
    # Fail closed: the per-job checks below would pass vacuously on no jobs.
    assert _codeql_jobs(), f"{_CODEQL_WORKFLOW.name}: no jobs found"


def test_codeql_workflow_token_starts_empty() -> None:
    assert _codeql_workflow().get("permissions") == {}, (
        f"{_CODEQL_WORKFLOW.name}: set workflow-level `permissions: {{}}` so a job "
        f"added later gets no token scopes it did not ask for"
    )


def test_codeql_job_permissions_are_exactly_what_it_uses() -> None:
    for job_id, job in _codeql_jobs():
        assert job.get("permissions") == _CODEQL_JOB_PERMISSIONS, (
            f"{_CODEQL_WORKFLOW.name} job '{job_id}': permissions must be exactly "
            f"{_CODEQL_JOB_PERMISSIONS} (found: {job.get('permissions')!r})"
        )


def test_codeql_checkout_does_not_persist_credentials() -> None:
    for job_id, job in _codeql_jobs():
        checkouts = _steps_using(job, "actions/checkout@")
        assert checkouts, f"{_CODEQL_WORKFLOW.name} job '{job_id}': no checkout step"
        for step in checkouts:
            assert (step.get("with") or {}).get("persist-credentials") is False, (
                f"{_CODEQL_WORKFLOW.name} job '{job_id}': checkout must set "
                f"`persist-credentials: false`"
            )


def test_codeql_job_runtime_is_bounded() -> None:
    for job_id, job in _codeql_jobs():
        timeout = job.get("timeout-minutes")
        assert isinstance(timeout, int) and 0 < timeout <= 60, (
            f"{_CODEQL_WORKFLOW.name} job '{job_id}': set `timeout-minutes` (<= 60); "
            f"the default lets a hung analysis hold a runner for 6 hours"
        )


def test_codeql_runs_the_extended_security_suite() -> None:
    for job_id, job in _codeql_jobs():
        inits = _steps_using(job, f"{_CODEQL_ACTION}/init@")
        assert inits, f"{_CODEQL_WORKFLOW.name} job '{job_id}': no CodeQL init step"
        for step in inits:
            assert (step.get("with") or {}).get("queries") == _CODEQL_QUERY_SUITE, (
                f"{_CODEQL_WORKFLOW.name} job '{job_id}': init must set "
                f"`queries: {_CODEQL_QUERY_SUITE}`"
            )
