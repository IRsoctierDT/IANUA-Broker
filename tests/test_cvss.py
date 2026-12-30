# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""CVSS v3.1 base scores: the calculator, the vector table, and its rendering."""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest

from mcpscan.atlas import (
    MAPPINGS,
    UNSCORED,
    VECTORS,
    CvssVectorError,
    base_score,
    cvss_for,
    cvss_for_check,
    cvss_variants,
    unscored_reason,
)
from mcpscan.atlas.cvss import rating, score_vector
from mcpscan.atlas.render import (
    render_json_atlas,
    render_terminal_atlas,
    render_terminal_matrix,
)
from mcpscan.domain import Finding, Report, Severity
from mcpscan.report import RenderOptions
from mcpscan.report.html import render_html
from mcpscan.report.json_report import render_json


# --- calculator: FIRST CVSS v3.1 specification formula ------------------------
# Reference scores are those published for these vectors (the v3.1
# specification's examples and NVD's calculator), not values produced by this
# module.
@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
        ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_base_score_matches_published_values(vector: str, expected: float) -> None:
    assert base_score(vector) == expected


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # no prefix
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # wrong version
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # metric missing
        "CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H",  # out of order
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # unknown value
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",  # temporal metric
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A",  # no value
    ],
)
def test_malformed_vectors_are_rejected_not_repaired(vector: str) -> None:
    with pytest.raises(CvssVectorError):
        base_score(vector)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, "None"),
        (0.1, "Low"),
        (3.9, "Low"),
        (4.0, "Medium"),
        (6.9, "Medium"),
        (7.0, "High"),
        (8.9, "High"),
        (9.0, "Critical"),
        (10.0, "Critical"),
    ],
)
def test_rating_bands(score: float, expected: str) -> None:
    assert rating(score) == expected


# --- the table ----------------------------------------------------------------
def _all_vectors() -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for check_id, entry in VECTORS.items():
        values = [entry] if isinstance(entry, str) else list(entry.values())
        pairs += [(check_id, v) for v in values]
    return pairs


def test_every_check_is_either_scored_or_explicitly_unscored() -> None:
    # Both directions, and never both: a new check must make this decision.
    assert set(VECTORS) | set(UNSCORED) == set(MAPPINGS)
    assert set(VECTORS) & set(UNSCORED) == set()


def test_every_vector_is_valid_and_scores_above_zero() -> None:
    for check_id, vector in _all_vectors():
        score = score_vector(vector)  # raises on a malformed vector
        assert 0.0 < score.score <= 10.0, check_id
        assert score.rating != "None", check_id


def test_scope_is_never_claimed_as_changed() -> None:
    # Stated policy: the table does not claim an impact outside the component.
    for check_id, vector in _all_vectors():
        assert "/S:U/" in vector, check_id


def test_every_unscored_check_gives_a_reason() -> None:
    for check_id, reason in UNSCORED.items():
        assert reason.strip(), check_id
        assert cvss_for_check(check_id, Severity.HIGH) is None
        assert cvss_variants(check_id) == ()
        assert unscored_reason(check_id) == reason


def test_known_vulnerabilities_defer_to_the_advisory() -> None:
    for check_id in ("PIN-KNOWN-VULN", "VULN-KNOWN"):
        assert "advisory" in UNSCORED[check_id]


@pytest.mark.parametrize(
    ("check_id", "severity", "expected"),
    [
        ("CRED-PLAINTEXT", Severity.CRITICAL, 5.5),
        ("CRED-GIT", Severity.HIGH, 6.5),
        ("CRED-REUSE", Severity.MEDIUM, 4.7),
        ("PIN-UNPINNED", Severity.MEDIUM, 7.5),
        ("SCOPE-DANGEROUS-ALLOW", Severity.HIGH, 7.5),
        ("SCOPE-WILDCARD", Severity.MEDIUM, 5.0),
        ("LP-AUTOAPPROVE-DESTRUCTIVE", Severity.HIGH, 6.8),
        ("LP-AUTOAPPROVE-WRITE", Severity.MEDIUM, 5.3),
        ("LIVE-TOOL-INJECTION-TEXT", Severity.HIGH, 8.1),
        ("LIVE-TOOL-HIDDEN-UNICODE", Severity.HIGH, 5.4),
        ("LIVE-TOOL-SHADOW", Severity.MEDIUM, 4.2),
        ("SRC-SHELL-EXEC", Severity.HIGH, 7.8),
        ("SRC-PATH-UNCONFINED", Severity.MEDIUM, 5.5),
        ("SRC-SSRF-FETCH", Severity.MEDIUM, 3.3),
        ("TELEMETRY-PERMS", Severity.MEDIUM, 4.4),
        ("LAN-EXPOSED", Severity.HIGH, 6.3),
        # severity-dependent rows
        ("EXPOSE-BIND", Severity.HIGH, 6.3),
        ("EXPOSE-BIND", Severity.CRITICAL, 7.3),
        ("LIVE-TOOLS-UNAUTHENTICATED", Severity.LOW, 5.3),
        ("LIVE-TOOLS-UNAUTHENTICATED", Severity.HIGH, 6.3),
    ],
)
def test_assigned_scores_are_pinned(check_id: str, severity: Severity, expected: float) -> None:
    # A change to a vector must show up here as a deliberate edit.
    score = cvss_for_check(check_id, severity)
    assert score is not None and score.score == expected


def test_wider_reach_never_scores_lower() -> None:
    for check_id, low, high in (
        ("EXPOSE-BIND", Severity.HIGH, Severity.CRITICAL),
        ("LIVE-TOOLS-UNAUTHENTICATED", Severity.LOW, Severity.HIGH),
    ):
        narrow, wide = cvss_for_check(check_id, low), cvss_for_check(check_id, high)
        assert narrow is not None and wide is not None
        assert wide.score > narrow.score


def test_severity_dependent_row_without_a_listed_severity_is_not_guessed() -> None:
    assert cvss_for_check("EXPOSE-BIND") is None
    assert cvss_for_check("EXPOSE-BIND", Severity.INFO) is None
    assert [s.score for s in cvss_variants("EXPOSE-BIND")] == [6.3, 7.3]


def test_unknown_check_id_fails_soft() -> None:
    assert cvss_for_check("NOT-A-CHECK", Severity.HIGH) is None
    assert cvss_variants("NOT-A-CHECK") == ()
    assert unscored_reason("NOT-A-CHECK") is None


# --- rendering ----------------------------------------------------------------
_VECTOR = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"


def test_terminal_atlas_shows_score_and_unscored_reason(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    report = make_report(make_finding(id="CRED-PLAINTEXT"), make_finding(id="TELEMETRY-ABSENT"))
    out = render_terminal_atlas(report, RenderOptions())
    assert f"↳ CVSS 3.1 5.5 (Medium) {_VECTOR}" in out
    assert "↳ CVSS not scored — a missing control, not an exploitable weakness" in out


def test_matrix_lists_a_score_or_a_reason_for_every_check() -> None:
    blocks = render_terminal_matrix().split("\n\n")[1:]
    assert len(blocks) == len(MAPPINGS)
    for block in blocks:
        assert "CVSS 3.1 " in block or "CVSS not scored — " in block, block


def test_json_atlas_carries_cvss_per_finding_and_a_matrix(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    report = make_report(make_finding(id="CRED-PLAINTEXT"), make_finding(id="VULN-KNOWN"))
    payload = json.loads(render_json_atlas(report, RenderOptions()))
    scored, unscored = payload["findings"]
    assert scored["cvss"] == {
        "version": "3.1",
        "vector": _VECTOR,
        "base_score": 5.5,
        "rating": "Medium",
        "source": "mcpscan-assigned",
    }
    assert "cvss" not in unscored
    assert set(payload["cvss_matrix"]) == set(MAPPINGS)
    assert payload["cvss_matrix"]["VULN-KNOWN"] == {
        "scores": [],
        "unscored_reason": "see the advisory's own CVSS",
    }
    assert [s["base_score"] for s in payload["cvss_matrix"]["EXPOSE-BIND"]["scores"]] == [6.3, 7.3]


def test_scan_json_carries_cvss_only_where_assigned(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    report = make_report(make_finding(id="CRED-PLAINTEXT"), make_finding(id="VULN-KNOWN"))
    findings = json.loads(render_json(report, RenderOptions()))["servers"][0]["findings"]
    by_id = {f["id"]: f for f in findings}
    assert by_id["CRED-PLAINTEXT"]["cvss"]["base_score"] == 5.5
    assert by_id["CRED-PLAINTEXT"]["cvss"]["source"] == "mcpscan-assigned"
    assert "cvss" not in by_id["VULN-KNOWN"]


def test_html_report_shows_score_and_unscored_reason(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    report = make_report(make_finding(id="CRED-PLAINTEXT"), make_finding(id="TELEMETRY-ABSENT"))
    html = render_html(report, RenderOptions())
    assert "CVSS v3.1 base · assigned by mcpscan" in html
    assert f"5.5 Medium <code>{_VECTOR}</code>" in html
    assert "not scored: a missing control, not an exploitable weakness" in html


def test_cvss_does_not_change_grades_or_severity(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    # The score is a citation: scoring and the gate read severity only.
    finding = make_finding(id="CRED-PLAINTEXT")
    assert cvss_for(finding) is not None
    assert finding.severity is make_finding(id="CRED-PLAINTEXT").severity
    report = make_report(finding)
    assert json.loads(render_json(report, RenderOptions()))["overall_grade"] == report.overall_grade
