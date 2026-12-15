# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Least-privilege analysis: auto-approval grants vs. declared tool effects.

A finding here must rest on two direct statements — a grant in a host config and
the server's own annotation in a captured tool list — so the negative cases
matter as much as the positive ones: read-only tools, unannotated tools, grants
for other servers and incomplete manifests must all yield zero findings.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from mcpscan import engine as engine_mod
from mcpscan.adapters.base import ParsedConfig, ServerDecl
from mcpscan.atlas import MAPPINGS
from mcpscan.checks.least_privilege import (
    MAX_GRANT_CHARS,
    MAX_GRANTS_PER_SERVER,
    SOURCE_ALLOW,
    SOURCE_AUTO_APPROVE,
    ServerGrantAnalysis,
    ToolEffect,
    analyze_least_privilege,
    analyze_server_grants,
    declared_effect,
    glob_match,
    normalize_server_name,
)
from mcpscan.cli import main
from mcpscan.discovery.live_tools import LiveManifest, manifest_from_tools_json
from mcpscan.discovery.sockets import EnumerationResult
from mcpscan.domain import Dimension, Severity
from mcpscan.drift import build_snapshot, diff_snapshots
from mcpscan.drift.model import DriftCause
from mcpscan.engine import scan
from mcpscan.report import RenderOptions
from mcpscan.trust import collect_trust
from mcpscan.trust.render import render_json_trust, render_terminal_trust

_PATH = "/proj/.mcp.json"
_OPTS = RenderOptions(absolute_paths=True, home="/home/u")


def _tool(name: str, **annotations: bool) -> dict[str, object]:
    tool: dict[str, object] = {
        "name": name,
        "description": f"{name} tool.",
        "inputSchema": {"type": "object"},
    }
    if annotations:
        tool["annotations"] = annotations
    return tool


_TOOLS = [
    _tool("read_file", readOnlyHint=True),
    _tool("delete_file", destructiveHint=True),
    _tool("write_file", readOnlyHint=False),
    _tool("mystery"),
]


def _manifest(tools: list[dict[str, object]] | None = None) -> LiveManifest:
    document = {"tools": _TOOLS if tools is None else tools}
    return manifest_from_tools_json(json.dumps(document).encode(), "tools.json")


def _config(
    auto_approve: tuple[str, ...] = (), allow: tuple[str, ...] = (), name: str = "files"
) -> ParsedConfig:
    server = ServerDecl(name=name, command="npx", args=("files@1.0.0",), auto_approve=auto_approve)
    return ParsedConfig(path=_PATH, servers=(server,), allow_permissions=allow)


def _analyze(config: ParsedConfig, manifest: LiveManifest | None = None) -> ServerGrantAnalysis:
    return analyze_server_grants("files", manifest or _manifest(), [config])


def _ids(analysis: ServerGrantAnalysis) -> list[str]:
    return [f.id for f in analysis.findings]


# --- declared_effect -----------------------------------------------------------


@pytest.mark.parametrize(
    ("annotations", "expected"),
    [
        ({"destructiveHint": True}, ToolEffect.DESTRUCTIVE),
        ({"destructiveHint": True, "readOnlyHint": True}, ToolEffect.DESTRUCTIVE),
        ({"readOnlyHint": True}, ToolEffect.READ_ONLY),
        ({"readOnlyHint": True, "destructiveHint": False}, ToolEffect.READ_ONLY),
        ({"readOnlyHint": False}, ToolEffect.WRITE),
        ({"readOnlyHint": False, "destructiveHint": False}, ToolEffect.WRITE),
        ({"destructiveHint": False}, ToolEffect.WRITE),
        ({}, ToolEffect.UNDECLARED),
        ({"title": "x", "openWorldHint": True}, ToolEffect.UNDECLARED),
        # Only real booleans are a statement; truthy look-alikes are not.
        ({"destructiveHint": "true"}, ToolEffect.UNDECLARED),
        ({"destructiveHint": 1}, ToolEffect.UNDECLARED),
        ({"readOnlyHint": "false"}, ToolEffect.UNDECLARED),
        (None, ToolEffect.UNDECLARED),
        (["destructiveHint"], ToolEffect.UNDECLARED),
        ("destructiveHint", ToolEffect.UNDECLARED),
    ],
)
def test_declared_effect(annotations: object, expected: ToolEffect) -> None:
    assert declared_effect(annotations) is expected


# --- glob_match ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "text", "expected"),
    [
        ("read_file", "read_file", True),
        ("read_file", "read_files", False),
        ("*", "", True),
        ("*", "anything", True),
        ("read_*", "read_file", True),
        ("read_*", "write_file", False),
        ("*_file", "read_file", True),
        ("*_file", "read_files", False),
        ("a*b*c", "aXbYc", True),
        ("a*b*c", "abc", True),
        ("a*b*c", "acb", False),
        ("ab*ba", "aba", False),  # prefix and suffix may not overlap
        ("a**b", "ab", True),
        ("", "", True),
        ("", "x", False),
        ("?", "x", False),  # only '*' is a wildcard
        ("[ab]", "a", False),
    ],
)
def test_glob_match(pattern: str, text: str, expected: bool) -> None:
    assert glob_match(pattern, text) is expected


def test_glob_match_is_not_exponential() -> None:
    # A backtracking regex would take effectively forever on this input.
    pattern, text = "*a" * 60 + "*b", "a" * 256
    start = time.perf_counter()
    assert glob_match(pattern, text) is False
    assert time.perf_counter() - start < 1.0


def test_normalize_server_name() -> None:
    assert normalize_server_name("my server.v2") == "my_server_v2"
    assert normalize_server_name("git-hub_1") == "git-hub_1"


# --- positive findings ---------------------------------------------------------


def test_exact_grant_on_destructive_tool_is_high() -> None:
    analysis = _analyze(_config(auto_approve=("delete_file",)))
    (finding,) = analysis.findings
    assert finding.id == "LP-AUTOAPPROVE-DESTRUCTIVE"
    assert finding.severity is Severity.HIGH and finding.dimension is Dimension.TOOL_SCOPE
    assert finding.location.path == _PATH
    assert "'delete_file'" in finding.title and "destructiveHint=true" in finding.rationale
    assert finding.remediation.endswith("confirmed.")


def test_exact_grant_on_state_changing_tool_is_medium() -> None:
    (finding,) = _analyze(_config(auto_approve=("write_file",))).findings
    assert finding.id == "LP-AUTOAPPROVE-WRITE" and finding.severity is Severity.MEDIUM
    assert "readOnlyHint=false" in finding.rationale


def test_wildcard_grant_reports_each_effect_once_and_counts_the_rest() -> None:
    analysis = _analyze(_config(auto_approve=("*",)))
    assert _ids(analysis) == ["LP-AUTOAPPROVE-DESTRUCTIVE", "LP-AUTOAPPROVE-WRITE"]
    (grant,) = analysis.grants
    assert grant.broad and grant.covered == 4
    assert (grant.destructive, grant.write) == (("delete_file",), ("write_file",))
    assert (grant.read_only, grant.undeclared) == (1, 1)
    assert analysis.auto_approved == analysis.advertised == 4
    assert "replacing the broad grant" in analysis.findings[0].remediation


def test_unused_exact_grant_is_low() -> None:
    (finding,) = _analyze(_config(auto_approve=("gone_tool",))).findings
    assert finding.id == "LP-GRANT-UNUSED" and finding.severity is Severity.LOW
    assert "'gone_tool'" in finding.title


@pytest.mark.parametrize(
    "entry",
    ["mcp__files__delete_file", "mcp__files__*", "mcp__files", "mcp__*", "mcp__f*__delete_*"],
)
def test_permission_allow_forms_reach_the_destructive_tool(entry: str) -> None:
    analysis = _analyze(_config(allow=(entry,)))
    assert "LP-AUTOAPPROVE-DESTRUCTIVE" in _ids(analysis)
    assert analysis.grants[0].source == SOURCE_ALLOW


def test_whole_server_allow_is_broad() -> None:
    (grant,) = _analyze(_config(allow=("mcp__files",))).grants
    assert grant.broad and grant.covered == 4


def test_qualified_auto_approve_entry_is_understood() -> None:
    analysis = _analyze(_config(auto_approve=("mcp__files__delete_file",)))
    assert _ids(analysis) == ["LP-AUTOAPPROVE-DESTRUCTIVE"]
    assert analysis.grants[0].source == SOURCE_AUTO_APPROVE


def test_unused_qualified_allow_entry_is_low() -> None:
    assert _ids(_analyze(_config(allow=("mcp__files__gone",)))) == ["LP-GRANT-UNUSED"]


def test_server_name_is_normalized_for_the_join() -> None:
    config = _config(allow=("mcp__my_files__delete_file",), name="my files")
    analysis = analyze_server_grants("my files", _manifest(), [config])
    assert _ids(analysis) == ["LP-AUTOAPPROVE-DESTRUCTIVE"]


def test_many_tools_are_summarised_not_listed() -> None:
    tools = [_tool(f"drop_{i:02d}", destructiveHint=True) for i in range(8)]
    (finding,) = _analyze(_config(auto_approve=("drop_*",)), _manifest(tools)).findings
    assert "8 tool(s)" in finding.title and "(+3 more)" in finding.title


def test_duplicate_tool_name_keeps_the_most_severe_effect() -> None:
    tools = [_tool("x", readOnlyHint=True), _tool("x", destructiveHint=True)]
    for ordered in (tools, tools[::-1]):
        analysis = _analyze(_config(auto_approve=("x",)), _manifest(ordered))
        assert _ids(analysis) == ["LP-AUTOAPPROVE-DESTRUCTIVE"] and analysis.advertised == 1


def test_grants_from_several_configs_are_joined() -> None:
    project = _config(auto_approve=("read_file",))
    settings = ParsedConfig(
        path="/proj/.claude/settings.json", allow_permissions=("mcp__files__delete_file",)
    )
    analysis = analyze_server_grants("files", _manifest(), [project, settings])
    (finding,) = analysis.findings
    assert finding.location.path == "/proj/.claude/settings.json"
    assert len(analysis.grants) == 2 and analysis.auto_approved == 2


# --- negative fixtures: zero findings ------------------------------------------


@pytest.mark.parametrize(
    "config",
    [
        _config(),  # no grants at all
        _config(auto_approve=("read_file",)),  # declared read-only
        _config(auto_approve=("mystery",)),  # no annotations: not provable either way
        _config(auto_approve=("read_*", "myst*")),  # wildcards over the same
        _config(allow=("mcp__files__read_file",)),
        _config(allow=("mcp__other__delete_file", "mcp__other", "mcp__other__*")),  # another server
        _config(allow=("mcp__filesystem__delete_file",)),  # a longer name is a different server
        _config(
            allow=("Bash(ls:*)", "Read", "delete_file")
        ),  # not MCP grants; bare allow is not scoped
        _config(
            auto_approve=("delete_file",), name="elsewhere"
        ),  # a different server's autoApprove
    ],
    ids=[
        "no-grants",
        "read-only",
        "undeclared",
        "safe-wildcards",
        "allow-read-only",
        "other-server",
        "prefix-name",
        "non-mcp-allow",
        "other-servers-autoapprove",
    ],
)
def test_clean_configurations_yield_no_findings(config: ParsedConfig) -> None:
    analysis = _analyze(config)
    assert analysis.analysed and analysis.complete
    assert analysis.findings == ()


def test_no_grant_is_recorded_for_another_server() -> None:
    assert _analyze(_config(allow=("mcp__other__delete_file",))).grants == ()


def test_broad_grant_over_an_empty_manifest_is_not_unused() -> None:
    analysis = _analyze(_config(auto_approve=("*",), allow=("mcp__files",)), _manifest([]))
    assert analysis.findings == () and analysis.grants == () and analysis.advertised == 0


def test_dangerous_named_grant_is_not_billed_twice() -> None:
    # 'run_command' already raises SCOPE-DANGEROUS-AUTOAPPROVE (HIGH) in scan.
    tools = [_tool("run_command", destructiveHint=True)]
    analysis = _analyze(_config(auto_approve=("run_command",)), _manifest(tools))
    assert analysis.findings == ()
    assert analysis.grants[0].destructive == ("run_command",)  # still shown as evidence


def test_incomplete_manifest_withholds_unused_findings() -> None:
    document = {"tools": [*_TOOLS, "not-a-tool"]}
    partial = manifest_from_tools_json(json.dumps(document).encode(), "tools.json")
    assert partial.ok and (partial.truncated or partial.malformed_entries)
    analysis = _analyze(_config(auto_approve=("gone_tool", "delete_file")), partial)
    assert not analysis.complete
    assert _ids(analysis) == ["LP-AUTOAPPROVE-DESTRUCTIVE"]  # direct evidence still stands
    assert not any(g.unused for g in analysis.grants)


def test_unusable_manifest_is_not_analysed_and_not_clean() -> None:
    broken = LiveManifest(url="tools.json", ok=False, error="unreadable")
    analysis = _analyze(_config(auto_approve=("delete_file",)), broken)
    assert not analysis.analysed and analysis.error == "unreadable" and analysis.findings == ()
    nameless = analyze_server_grants("files", LiveManifest(url="t", ok=False), [])
    assert nameless.error == "manifest unavailable"


# --- bounds --------------------------------------------------------------------


def test_grant_count_is_capped_and_flagged() -> None:
    entries = tuple(f"tool_{i:04d}" for i in range(MAX_GRANTS_PER_SERVER + 10))
    analysis = _analyze(_config(auto_approve=entries))
    assert analysis.truncated and len(analysis.grants) == MAX_GRANTS_PER_SERVER


def test_overlong_grant_is_skipped_and_flagged() -> None:
    analysis = _analyze(_config(auto_approve=("x" * (MAX_GRANT_CHARS + 1), "delete_file")))
    assert analysis.truncated and _ids(analysis) == ["LP-AUTOAPPROVE-DESTRUCTIVE"]


def test_untrusted_names_are_bounded_in_titles() -> None:
    long_name = "d" * 200
    tools = [_tool(long_name, destructiveHint=True)]
    (finding,) = _analyze(_config(auto_approve=("d*",)), _manifest(tools)).findings
    assert long_name not in finding.title and "…" in finding.title


def test_analyze_least_privilege_keeps_order() -> None:
    config = _config(auto_approve=("delete_file",))
    results = analyze_least_privilege([config], [("zeta", _manifest()), ("files", _manifest())])
    assert [r.server_name for r in results] == ["zeta", "files"]
    assert results[0].findings == () and len(results[1].findings) == 1


def test_every_lp_id_is_mapped() -> None:
    for check_id in ("LP-AUTOAPPROVE-DESTRUCTIVE", "LP-AUTOAPPROVE-WRITE", "LP-GRANT-UNUSED"):
        assert check_id in MAPPINGS


# --- engine wiring -------------------------------------------------------------


def _project(tmp_path: Path, auto_approve: list[str], tools: list[dict[str, object]]) -> Path:
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "files": {
                        "command": "npx",
                        "args": ["files@1.0.0"],
                        "autoApprove": auto_approve,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    manifest = tmp_path / "tools.json"
    manifest.write_text(json.dumps({"tools": tools}), encoding="utf-8")
    return manifest


def _scan(tmp_path: Path, manifest: Path, name: str = "files") -> dict[str, list[str]]:
    report = scan(roots=[tmp_path], enumerate_sockets=False, tools_json_targets=((name, manifest),))
    return {s.id: [f.id for f in s.findings] for s in report.servers}


def test_scan_attaches_findings_to_the_named_manifest_server(tmp_path: Path) -> None:
    manifest = _project(tmp_path, ["delete_file", "gone"], _TOOLS)
    by_server = _scan(tmp_path, manifest)
    assert sorted(by_server["tools-json://files"]) == [
        "LP-AUTOAPPROVE-DESTRUCTIVE",
        "LP-GRANT-UNUSED",
    ]


def test_scan_clean_project_has_no_lp_findings(tmp_path: Path) -> None:
    manifest = _project(tmp_path, ["read_file"], _TOOLS)
    by_server = _scan(tmp_path, manifest)
    assert by_server["tools-json://files"] == []
    assert not any(i.startswith("LP-") for ids in by_server.values() for i in ids)


def test_scan_does_not_join_a_manifest_under_another_name(tmp_path: Path) -> None:
    manifest = _project(tmp_path, ["delete_file"], _TOOLS)
    assert _scan(tmp_path, manifest, name="unrelated")["tools-json://unrelated"] == []


def test_scan_without_a_manifest_emits_no_lp_findings(tmp_path: Path) -> None:
    _project(tmp_path, ["delete_file", "*"], _TOOLS)
    report = scan(roots=[tmp_path], enumerate_sockets=False)
    assert not any(f.id.startswith("LP-") for s in report.servers for f in s.findings)


def test_sandboxed_stdio_manifest_is_joined_but_loopback_capture_is_not(tmp_path: Path) -> None:
    _project(tmp_path, ["delete_file"], _TOOLS)
    report = scan(
        roots=[tmp_path],
        enumerate_sockets=False,
        inspect_live_tools=True,
        live_tools_targets=(("127.0.0.1", 9, "/mcp"),),
        live_capture=lambda _h, _p, _path: _manifest(),
        stdio_targets=(("files", "img@sha256:" + "0" * 64),),
        stdio_capture=lambda _name, _image: _manifest(),
    )
    by_server = {s.id: [f.id for f in s.findings] for s in report.servers}
    assert by_server["stdio://files"] == ["LP-AUTOAPPROVE-DESTRUCTIVE"]
    # A loopback capture has no declared name to join on: analysed by nobody.
    assert by_server["live://127.0.0.1:9/mcp"] == []


def test_removing_the_grant_is_an_improvement_with_a_config_cause(tmp_path: Path) -> None:
    manifest = _project(tmp_path, ["delete_file"], _TOOLS)
    before = build_snapshot(
        scan(roots=[tmp_path], enumerate_sockets=False, tools_json_targets=(("files", manifest),))
    )
    _project(tmp_path, [], _TOOLS)
    after = build_snapshot(
        scan(roots=[tmp_path], enumerate_sockets=False, tools_json_targets=(("files", manifest),))
    )
    forward = [e for e in diff_snapshots(after, before).entries if "LP-" in e.key]
    assert [e.cause for e in forward] == [DriftCause.CONFIG_DRIFT]
    assert diff_snapshots(after, before).regressions  # granting it is the regression
    assert [e for e in diff_snapshots(before, after).improvements if "LP-" in e.key]


# --- trust surface -------------------------------------------------------------


def test_trust_report_carries_the_analysis_without_moving_the_score(tmp_path: Path) -> None:
    manifest = _project(tmp_path, ["delete_file", "gone"], _TOOLS)
    plain = collect_trust(roots=[tmp_path])
    measured = collect_trust(roots=[tmp_path], tools_json=(("files", manifest),))
    assert plain.least_privilege == () and plain.unanalysed == ()
    assert [p.score for p in measured.profiles] == [p.score for p in plain.profiles]
    (analysis,) = measured.least_privilege
    assert analysis.auto_approved == 1 and analysis.advertised == 4

    text = render_terminal_trust(measured, _OPTS)
    assert "Least privilege" in text and "1 of 4 advertised tool(s) are auto-approved" in text
    assert "⚠ destructive: 'delete_file'" in text
    assert "names a tool this server does not advertise" in text
    assert "Least privilege" not in render_terminal_trust(plain, _OPTS)

    payload = json.loads(render_json_trust(measured, _OPTS))
    (entry,) = payload["least_privilege"]
    assert entry["finding_ids"] == ["LP-AUTOAPPROVE-DESTRUCTIVE", "LP-GRANT-UNUSED"]
    assert entry["grants"][0]["destructive"] == ["delete_file"]
    assert json.loads(render_json_trust(plain, _OPTS))["least_privilege"] == []


def test_trust_render_covers_notes_and_empty_cases(tmp_path: Path) -> None:
    partial = tmp_path / "partial.json"
    partial.write_text(json.dumps({"tools": [*_TOOLS, 7]}), encoding="utf-8")
    many = [_tool(f"drop_{i}", destructiveHint=True) for i in range(7)]
    manifest = _project(tmp_path, ["drop_*", *[f"t{i}" for i in range(300)]], many)
    report = collect_trust(
        roots=[tmp_path],
        tools_json=(("files", manifest), ("lonely", partial), ("missing", tmp_path / "nope.json")),
    )
    text = render_terminal_trust(report, _OPTS)
    assert "(+2 more)" in text
    assert "too many grants" in text
    assert "tool list is incomplete" in text
    assert "no auto-approval grant reaches this server's tools" in text
    assert "'missing': NOT ANALYSED" in text
    assert [a.server_name for a in report.unanalysed] == ["missing"]


def test_trust_with_only_a_manifest_and_no_servers(tmp_path: Path) -> None:
    manifest = tmp_path / "tools.json"
    manifest.write_text(json.dumps({"tools": _TOOLS}), encoding="utf-8")
    report = collect_trust(roots=[tmp_path], tools_json=(("files", manifest),))
    text = render_terminal_trust(report, _OPTS)
    assert "No MCP servers found to analyze." in text and "Least privilege" in text


def test_trust_terminal_defangs_hostile_names(tmp_path: Path) -> None:
    hostile = "del\x1b[2J\nforged"
    manifest = _project(tmp_path, ["del*"], [_tool(hostile, destructiveHint=True)])
    text = render_terminal_trust(
        collect_trust(roots=[tmp_path], tools_json=(("files", manifest),)), _OPTS
    )
    assert "\x1b" not in text and "\nforged" not in text


# --- CLI -----------------------------------------------------------------------


def test_cli_trust_accepts_tools_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest = _project(tmp_path, ["delete_file"], _TOOLS)
    dest = tmp_path / "trust.json"
    argv = ["trust", "--root", str(tmp_path), "--tools-json", f"files={manifest}"]
    assert main([*argv, "--json", str(dest)]) == 0
    assert "⚠ destructive: 'delete_file'" in capsys.readouterr().out
    assert json.loads(dest.read_text(encoding="utf-8"))["least_privilege"][0]["analysed"] is True


def test_cli_trust_fails_closed_on_an_unusable_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _project(tmp_path, ["delete_file"], _TOOLS)
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["trust", "--root", str(tmp_path), "--tools-json", f"files={bad}"]) == 2
    captured = capsys.readouterr()
    assert "NOT ANALYSED" in captured.out and "could not be analysed for: 'files'" in captured.err


def test_cli_scan_reports_and_gates_on_lp_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine_mod, "enumerate_listening", lambda: EnumerationResult(sockets=()))
    manifest = _project(tmp_path, ["delete_file"], _TOOLS)
    argv = ["scan", "--root", str(tmp_path), "--tools-json", f"files={manifest}"]
    assert main(argv) == 1  # HIGH meets the default --fail-on high
    assert "declares destructive: 'delete_file'" in capsys.readouterr().out
    _project(tmp_path, ["read_file"], _TOOLS)
    assert main(argv) == 0


@pytest.mark.parametrize("command", ["inventory", "atlas", "graph", "selftest"])
def test_tools_json_is_still_refused_where_it_would_be_ignored(
    command: str, tmp_path: Path
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([command, "--tools-json", str(tmp_path / "t.json")])
    assert excinfo.value.code == 2
