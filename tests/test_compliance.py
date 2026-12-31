# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""The compliance scorecard (VISION Tier 6): model, renderers and CLI."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path

import pytest

from mcpscan import cli as cli_mod
from mcpscan import engine as engine_mod
from mcpscan.atlas.model import MAPPINGS, Framework
from mcpscan.cli import main
from mcpscan.compliance import (
    CHECK_ACTIVATION,
    CLOSED_CATALOGS,
    Activation,
    ControlRow,
    Scorecard,
    Status,
    activation_hint,
    build_scorecard,
    scope_from_flags,
)
from mcpscan.compliance.render import (
    COMPLIANCE_SCHEMA_VERSION,
    DISCLAIMER,
    render_json_scorecard,
    render_terminal_scorecard,
)
from mcpscan.domain import Acceptance, Finding, Report, Severity

DEFAULT = scope_from_flags()
EVERYTHING = frozenset(Activation) - {Activation.LAN}


def _row(card: Scorecard, framework: Framework, ref: str) -> ControlRow:
    fw = next(f for f in card.frameworks if f.framework is framework)
    return next(r for r in fw.rows if r.ref == ref)


# --- static tables -----------------------------------------------------------
def test_every_mapped_check_states_how_it_is_enabled() -> None:
    # A new check must not ship without an activation: the scorecard would
    # otherwise raise, or worse, guess whether it ran.
    assert set(CHECK_ACTIVATION) == set(MAPPINGS)


def test_every_activation_has_a_display_hint() -> None:
    for activation in Activation:
        assert activation_hint(activation)


def test_closed_catalogs_have_the_published_sizes_and_unique_refs() -> None:
    sizes = {f: len(items) for f, items in CLOSED_CATALOGS.items()}
    assert sizes == {
        Framework.OWASP_LLM: 10,
        Framework.OWASP_MCP: 10,
        Framework.NIST_AI_RMF: 4,
        Framework.CIS: 18,
    }
    for items in CLOSED_CATALOGS.values():
        refs = [ref for ref, _title in items]
        assert len(refs) == len(set(refs))


def test_open_ended_frameworks_have_no_catalog() -> None:
    assert Framework.ATTACK not in CLOSED_CATALOGS
    assert Framework.ATLAS not in CLOSED_CATALOGS


def test_catalog_titles_agree_with_the_atlas_mapping_table() -> None:
    # One source of truth per title: a citation the atlas makes must exist in
    # the catalog under the same name, or the two views would disagree.
    for check_id, refs in MAPPINGS.items():
        for ref in refs:
            catalog = CLOSED_CATALOGS.get(ref.framework)
            if catalog is None:
                continue
            assert dict(catalog).get(ref.ref) == ref.title, (check_id, ref)


def test_cli_framework_choices_match_the_framework_enum() -> None:
    assert tuple(f.value for f in Framework) == cli_mod._COMPLIANCE_FRAMEWORKS


# --- scope -------------------------------------------------------------------
def test_default_scope_is_only_the_default_scan() -> None:
    assert frozenset({Activation.DEFAULT}) == DEFAULT


def test_lan_is_never_in_scope() -> None:
    everything = scope_from_flags(
        online=True,
        inspect_token_stores=True,
        inspect_process_env=True,
        inspect_telemetry=True,
        inspect_broker=True,
        inspect_skill_content=True,
        inspect_server_source=True,
        inspect_live_tools=True,
        tools_json=True,
        spawn_stdio=True,
    )
    assert everything == EVERYTHING


def test_tools_json_alone_gives_a_tool_list_but_no_live_handshake() -> None:
    scope = scope_from_flags(tools_json=True)
    assert Activation.TOOL_LIST in scope
    assert Activation.NAMED_TOOL_LIST in scope
    assert Activation.LIVE_HTTP not in scope


def test_live_tools_alone_gives_no_named_tool_list() -> None:
    scope = scope_from_flags(inspect_live_tools=True)
    assert {Activation.TOOL_LIST, Activation.LIVE_HTTP} <= scope
    assert Activation.NAMED_TOOL_LIST not in scope


def test_spawn_stdio_counts_only_with_live_tools() -> None:
    assert Activation.NAMED_TOOL_LIST not in scope_from_flags(spawn_stdio=True)
    assert Activation.NAMED_TOOL_LIST in scope_from_flags(inspect_live_tools=True, spawn_stdio=True)


# --- statuses ----------------------------------------------------------------
def test_clean_default_scan_has_no_findings_rows_and_no_false_passes(
    make_report: Callable[..., Report],
) -> None:
    card = build_scorecard(make_report(), DEFAULT)
    statuses = {r.status for fw in card.frameworks for r in fw.rows}
    assert Status.FINDINGS not in statuses
    # T1078 is cited only by CRED-REUSE, a default check: fully run, nothing found.
    assert _row(card, Framework.ATTACK, "T1078").status is Status.NO_FINDINGS
    # MCP08 is cited only by opt-in checks: a default scan must not call it clean.
    mcp08 = _row(card, Framework.OWASP_MCP, "MCP08")
    assert mcp08.status is Status.NOT_ASSESSED
    assert mcp08.checks_not_run == mcp08.checks
    assert "--inspect-telemetry" in mcp08.needs


def test_item_with_no_check_is_reported_as_no_check(
    make_report: Callable[..., Report],
) -> None:
    card = build_scorecard(make_report(), EVERYTHING)
    for framework, ref in (
        (Framework.OWASP_MCP, "MCP09"),
        (Framework.OWASP_MCP, "MCP10"),
        (Framework.NIST_AI_RMF, "MEASURE"),
        (Framework.CIS, "Control 18"),
    ):
        row = _row(card, framework, ref)
        assert row.status is Status.NO_CHECK and row.checks == ()


def test_partial_when_only_some_mapped_checks_ran(
    make_report: Callable[..., Report],
) -> None:
    # MCP03 is cited by default checks (TOOL-*) and by opt-in ones (LIVE-TOOL-*).
    row = _row(build_scorecard(make_report(), DEFAULT), Framework.OWASP_MCP, "MCP03")
    assert row.status is Status.PARTIAL
    assert 0 < len(row.checks_not_run) < len(row.checks)


def test_full_scope_turns_partial_rows_into_no_findings(
    make_report: Callable[..., Report],
) -> None:
    card = build_scorecard(make_report(), EVERYTHING)
    assert _row(card, Framework.OWASP_MCP, "MCP03").status is Status.NO_FINDINGS
    assert _row(card, Framework.OWASP_MCP, "MCP08").status is Status.NO_FINDINGS
    # LAN-EXPOSED never runs here, so an item it shares stays short of a clean row.
    t1190 = _row(card, Framework.ATTACK, "T1190")
    assert t1190.status is Status.PARTIAL
    assert t1190.checks_not_run == ("LAN-EXPOSED",)


def test_finding_marks_every_item_its_check_cites(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    report = make_report(
        make_finding(id="CRED-PLAINTEXT", severity=Severity.HIGH),
        make_finding(id="CRED-PLAINTEXT", severity=Severity.CRITICAL),
        make_finding(id="CRED-GIT", severity=Severity.LOW),
    )
    card = build_scorecard(report, DEFAULT)
    row = _row(card, Framework.OWASP_MCP, "MCP01")
    assert row.status is Status.FINDINGS
    assert row.finding_count == 3
    assert row.worst_severity is Severity.CRITICAL
    assert row.finding_ids == ("CRED-GIT", "CRED-PLAINTEXT")
    assert row.accepted_count == 0
    for ref in MAPPINGS["CRED-PLAINTEXT"]:
        assert _row(card, ref.framework, ref.ref).status is Status.FINDINGS


def test_findings_status_wins_even_when_other_checks_did_not_run(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    row = _row(
        build_scorecard(make_report(make_finding(id="TOOL-INJECTION-TEXT")), DEFAULT),
        Framework.OWASP_MCP,
        "MCP03",
    )
    assert row.status is Status.FINDINGS and row.checks_not_run


def test_acceptance_is_counted_but_does_not_clear_the_row(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    live = Acceptance(owner="a", accepted="2026-01-01", expires="2027-01-01", reason="r")
    lapsed = dataclasses.replace(live, expired=True)
    report = make_report(
        dataclasses.replace(make_finding(id="SCOPE-WILDCARD"), acceptance=live),
        dataclasses.replace(make_finding(id="SCOPE-WILDCARD"), acceptance=lapsed),
    )
    row = _row(build_scorecard(report, DEFAULT), Framework.OWASP_MCP, "MCP02")
    assert row.status is Status.FINDINGS
    assert (row.finding_count, row.accepted_count) == (2, 1)


def test_unmapped_finding_is_counted_not_dropped_silently(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    card = build_scorecard(make_report(make_finding(id="NOT-A-REAL-CHECK")), DEFAULT)
    assert card.unmapped_findings == 1
    assert all(r.status is not Status.FINDINGS for fw in card.frameworks for r in fw.rows)


def test_incomplete_sources_are_counted(make_report: Callable[..., Report]) -> None:
    report = make_report()
    partial = dataclasses.replace(report.servers[0], inspection_incomplete=True)
    card = build_scorecard(dataclasses.replace(report, servers=(partial,)), DEFAULT)
    assert card.incomplete_sources == 1


def test_framework_filter_keeps_order_and_drops_duplicates(
    make_report: Callable[..., Report],
) -> None:
    card = build_scorecard(
        make_report(), DEFAULT, [Framework.CIS, Framework.OWASP_MCP, Framework.CIS]
    )
    assert [f.framework for f in card.frameworks] == [Framework.CIS, Framework.OWASP_MCP]


def test_closed_frameworks_list_every_item_open_ones_only_cited(
    make_report: Callable[..., Report],
) -> None:
    card = build_scorecard(make_report(), DEFAULT)
    by = {f.framework: f for f in card.frameworks}
    assert by[Framework.CIS].closed and len(by[Framework.CIS].rows) == 18
    assert not by[Framework.ATTACK].closed
    assert all(r.status is not Status.NO_CHECK for r in by[Framework.ATTACK].rows)
    refs = [r.ref for r in by[Framework.ATTACK].rows]
    assert refs == sorted(refs)


# --- renderers ---------------------------------------------------------------
def test_terminal_states_the_disclaimer_and_what_did_not_run(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    report = make_report(make_finding(id="CRED-PLAINTEXT"))
    out = render_terminal_scorecard(build_scorecard(report, DEFAULT))
    assert DISCLAIMER in out
    assert "Inspections run: default scan" in out
    assert "Not run:" in out and "--inspect-broker" in out
    assert "MCP01 Token Mismanagement & Secret Exposure — 1 finding(s), worst CRITICAL" in out
    assert "MCP09 Shadow MCP Servers — mcpscan has no check for this item" in out
    assert "cited techniques only" in out and "all 18 items" in out
    assert "Warning:" not in out and "Note:" not in out


def test_terminal_warns_on_incomplete_and_unmapped(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    report = make_report(make_finding(id="NOT-A-REAL-CHECK"))
    partial = dataclasses.replace(report.servers[0], inspection_incomplete=True)
    out = render_terminal_scorecard(
        build_scorecard(dataclasses.replace(report, servers=(partial,)), DEFAULT)
    )
    assert "Warning: 1 source(s) could not be fully inspected" in out
    assert "Note: 1 finding(s) have no framework mapping" in out


def test_terminal_shows_accepted_count(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    live = Acceptance(owner="a", accepted="2026-01-01", expires="2027-01-01", reason="r")
    report = make_report(dataclasses.replace(make_finding(id="SCOPE-WILDCARD"), acceptance=live))
    out = render_terminal_scorecard(build_scorecard(report, DEFAULT, [Framework.OWASP_MCP]))
    assert "1 finding(s), worst CRITICAL, 1 accepted: SCOPE-WILDCARD" in out


def test_terminal_with_everything_run_has_no_not_run_line(
    make_report: Callable[..., Report],
) -> None:
    out = render_terminal_scorecard(build_scorecard(make_report(), frozenset(Activation)))
    assert "Not run:" not in out


def test_finding_text_never_reaches_the_output(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    # Titles, paths and rationales can carry scanned or remote text. The
    # scorecard prints only static ids, titles and counts.
    hostile = make_finding(
        id="CRED-PLAINTEXT", title="\x1b[31mPWNED", path="/secret/\x1b]0;x", rationale="PWNED"
    )
    card = build_scorecard(make_report(hostile), DEFAULT)
    for text in (render_terminal_scorecard(card), render_json_scorecard(card)):
        assert "PWNED" not in text and "\x1b" not in text and "/secret/" not in text


def test_json_is_stable_and_complete(
    make_report: Callable[..., Report], make_finding: Callable[..., Finding]
) -> None:
    card = build_scorecard(make_report(make_finding(id="CRED-PLAINTEXT")), DEFAULT)
    text = render_json_scorecard(card)
    assert text == render_json_scorecard(card)
    payload = json.loads(text)
    assert payload["schema_version"] == COMPLIANCE_SCHEMA_VERSION == "1.0"
    assert payload["disclaimer"] == DISCLAIMER
    assert payload["scope"]["run"] == ["default"]
    assert "lan" in payload["scope"]["not_run"]
    assert [f["framework"] for f in payload["frameworks"]] == [f.value for f in Framework]
    mcp = next(f for f in payload["frameworks"] if f["framework"] == "owasp_mcp_top10")
    assert mcp["closed_list"] is True and sum(mcp["summary"].values()) == 10
    mcp01 = next(i for i in mcp["items"] if i["ref"] == "MCP01")
    assert mcp01["status"] == "findings" and mcp01["worst_severity"] == "critical"
    mcp09 = next(i for i in mcp["items"] if i["ref"] == "MCP09")
    assert mcp09 == {
        "ref": "MCP09",
        "title": "Shadow MCP Servers",
        "status": "no_check",
        "checks": [],
        "checks_not_run": [],
        "needs": [],
        "finding_count": 0,
        "accepted_count": 0,
        "worst_severity": None,
        "finding_ids": [],
    }


# --- CLI ---------------------------------------------------------------------
def test_cli_prints_scorecard_and_uses_the_scan_gate(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_report: Callable[..., Report],
    make_finding: Callable[..., Finding],
) -> None:
    monkeypatch.setattr(
        engine_mod, "scan", lambda **_: make_report(make_finding(id="CRED-PLAINTEXT"))
    )
    assert main(["compliance"]) == 1  # critical >= the default --fail-on high
    out = capsys.readouterr().out
    assert "compliance scorecard" in out and "MCP01" in out


def test_cli_gate_ignores_findings_below_the_threshold(
    monkeypatch: pytest.MonkeyPatch,
    make_report: Callable[..., Report],
    make_finding: Callable[..., Finding],
) -> None:
    low = make_finding(id="CRED-PLAINTEXT", severity=Severity.LOW)
    monkeypatch.setattr(engine_mod, "scan", lambda **_: make_report(low))
    assert main(["compliance"]) == 0
    assert main(["compliance", "--fail-on", "low"]) == 1


def test_cli_clean_scan_exits_zero(
    monkeypatch: pytest.MonkeyPatch, make_report: Callable[..., Report]
) -> None:
    monkeypatch.setattr(engine_mod, "scan", lambda **_: make_report())
    assert main(["compliance"]) == 0


def test_cli_scope_follows_the_opt_in_flags(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_report: Callable[..., Report],
) -> None:
    seen: dict[str, object] = {}

    def fake_scan(**kwargs: object) -> Report:
        seen.update(kwargs)
        return make_report()

    monkeypatch.setattr(engine_mod, "scan", fake_scan)
    assert main(["compliance", "--inspect-telemetry", "--framework", "owasp_mcp_top10"]) == 0
    captured = capsys.readouterr()
    assert seen["inspect_telemetry"] is True  # the inspection really ran
    assert "--inspect-telemetry" in captured.err  # and was disclosed, as in scan
    assert "Inspections run: default scan; --inspect-telemetry" in captured.out
    assert "OWASP MCP Top 10" in captured.out and "CIS Controls" not in captured.out
    assert "MCP08 Lack of Audit and Telemetry — 3 of 6 checks ran" in captured.out


def test_cli_writes_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, make_report: Callable[..., Report]
) -> None:
    monkeypatch.setattr(engine_mod, "scan", lambda **_: make_report())
    dest = tmp_path / "card.json"
    assert main(["compliance", "--json", str(dest)]) == 0
    assert json.loads(dest.read_text(encoding="utf-8"))["schema_version"] == "1.0"


def test_cli_accepts_tools_json(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    make_report: Callable[..., Report],
) -> None:
    monkeypatch.setattr(engine_mod, "scan", lambda **_: make_report())
    saved = tmp_path / "tools.json"
    saved.write_text('{"tools": []}', encoding="utf-8")
    assert main(["compliance", "--tools-json", f"saved={saved}"]) == 0
    assert "--tools-json NAME=PATH or --spawn-stdio" in capsys.readouterr().out.split("Not run")[0]


def test_cli_rejects_unknown_framework(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["compliance", "--framework", "iso_27001"])
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["scan", "atlas", "trust"])
def test_framework_flag_is_refused_outside_compliance(
    command: str, capsys: pytest.CaptureFixture[str]
) -> None:
    # Fail closed: an ignored filter would look like it narrowed the output.
    with pytest.raises(SystemExit) as exc:
        main([command, "--framework", "nist_ai_rmf"])
    assert exc.value.code == 2
    assert "--framework is used only with compliance" in capsys.readouterr().err
