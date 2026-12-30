# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""LIVE-TOOLS-UNAUTHENTICATED: a live server that answers an anonymous client.

Network tests talk only to the stdlib fixture in ``_live_mcp_server`` bound to
``127.0.0.1`` on an ephemeral port.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _live_mcp_server import FixtureServer, ServerBehaviour

from mcpscan import cli, engine
from mcpscan.atlas import Framework, refs_for
from mcpscan.checks.authentication import check_unauthenticated_listing
from mcpscan.discovery.live_tools import LiveManifest, capture_manifest
from mcpscan.discovery.sockets import EnumerationResult, ListeningSocket
from mcpscan.domain import Dimension, Report, Severity

_ID = "LIVE-TOOLS-UNAUTHENTICATED"


def _ok(url: str = "http://127.0.0.1:8765/mcp") -> LiveManifest:
    return LiveManifest(url=url, ok=True)


# --- the pure check -----------------------------------------------------------


def test_anonymous_listing_on_loopback_is_low() -> None:
    (finding,) = check_unauthenticated_listing(_ok())
    assert finding.id == _ID
    assert finding.severity is Severity.LOW
    assert finding.dimension is Dimension.EXPOSURE
    assert finding.location.path == "http://127.0.0.1:8765/mcp"
    assert "(loopback)" in finding.title


def test_anonymous_listing_bound_beyond_loopback_is_high() -> None:
    (finding,) = check_unauthenticated_listing(_ok(), beyond_loopback=True)
    assert finding.severity is Severity.HIGH
    assert "beyond loopback" in finding.title
    # Reachability is still not asserted as fact.
    assert "routing and firewall policy" in finding.rationale


@pytest.mark.parametrize("beyond", [False, True])
def test_finding_states_what_was_not_tested(beyond: bool) -> None:
    (finding,) = check_unauthenticated_listing(_ok(), beyond_loopback=beyond)
    assert "never invokes a tool" in finding.rationale
    assert "Origin header" in finding.rationale


@pytest.mark.parametrize("error", ["http_401", "http_403", "ConnectionRefusedError", ""])
def test_failed_capture_is_not_evidence(error: str) -> None:
    # Clean/negative: a server that refused the anonymous handshake (or was not
    # reached at all) has not been shown to lack authentication.
    manifest = LiveManifest(url="http://127.0.0.1:8765/mcp", ok=False, error=error)
    assert check_unauthenticated_listing(manifest, beyond_loopback=True) == []


@pytest.mark.parametrize("url", ["stdio://notes", "tools-json://notes", "/repo/tools.json", ""])
def test_non_http_manifests_are_out_of_scope(url: str) -> None:
    # A sandboxed stdio server has no listener; a saved file says nothing about
    # how it was obtained.
    assert check_unauthenticated_listing(_ok(url), beyond_loopback=True) == []


def test_real_capture_without_credentials_is_flagged() -> None:
    with FixtureServer() as srv:
        manifest = capture_manifest("127.0.0.1", srv.port)
        sent = srv.behaviour.headers_seen
    assert manifest.ok
    assert all("authorization" not in h and "cookie" not in h for h in sent)
    assert [f.id for f in check_unauthenticated_listing(manifest)] == [_ID]


@pytest.mark.parametrize("status", [401, 403])
def test_real_server_requiring_credentials_is_not_flagged(status: int) -> None:
    with FixtureServer(ServerBehaviour(status=status)) as srv:
        manifest = capture_manifest("127.0.0.1", srv.port)
    assert not manifest.ok and manifest.error == f"http_{status}"
    assert check_unauthenticated_listing(manifest) == []


# --- engine wiring ------------------------------------------------------------


def _scan(
    tmp_path: Path, port: int, *, enumerate_sockets: bool = False, tools_json: Path | None = None
) -> Report:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    root = tmp_path / "repo"
    root.mkdir(exist_ok=True)
    return engine.scan(
        roots=[root],
        system="Linux",
        env={"HOME": str(home)},
        enumerate_sockets=enumerate_sockets,
        inspect_live_tools=True,
        live_tools_targets=[("127.0.0.1", port, "/mcp")],
        tools_json_targets=[("saved", tools_json)] if tools_json else (),
    )


def _auth_findings(report: Report, scheme: str = "live://") -> list[Severity]:
    return [
        f.severity
        for s in report.servers
        if s.id.startswith(scheme)
        for f in s.findings
        if f.id == _ID
    ]


def test_scan_flags_anonymous_loopback_server_as_low(tmp_path: Path) -> None:
    with FixtureServer() as srv:
        report = _scan(tmp_path, srv.port)
    assert _auth_findings(report) == [Severity.LOW]


@pytest.mark.parametrize("status", [401, 403])
def test_scan_does_not_flag_a_server_requiring_credentials(tmp_path: Path, status: int) -> None:
    with FixtureServer(ServerBehaviour(status=status)) as srv:
        report = _scan(tmp_path, srv.port)
    (server,) = [s for s in report.servers if s.id.startswith("live://")]
    assert [f.id for f in server.findings] == ["LIVE-TOOLS-UNAVAILABLE"]


@pytest.mark.parametrize(
    ("bind", "expected"),
    [
        ("0.0.0.0", Severity.HIGH),  # wildcard
        ("192.168.1.20", Severity.HIGH),  # private LAN
        ("127.0.0.1", Severity.LOW),  # loopback only
    ],
)
def test_scan_escalates_only_when_the_same_port_is_bound_beyond_loopback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bind: str, expected: Severity
) -> None:
    with FixtureServer() as srv:
        sockets = (
            ListeningSocket(ip=bind, port=srv.port, pid=None, proc_name=None),
            # A different port bound to the wildcard must not escalate this one.
            ListeningSocket(ip="0.0.0.0", port=srv.port + 1, pid=None, proc_name=None),
        )
        monkeypatch.setattr(engine, "enumerate_listening", lambda: EnumerationResult(sockets))
        report = _scan(tmp_path, srv.port, enumerate_sockets=True)
    assert _auth_findings(report) == [expected]


def test_saved_manifest_is_never_flagged(tmp_path: Path) -> None:
    saved = tmp_path / "tools.json"
    saved.write_text('{"tools": []}', encoding="utf-8")
    with FixtureServer() as srv:
        report = _scan(tmp_path, srv.port, tools_json=saved)
    assert any(s.id == "tools-json://saved" for s in report.servers)
    assert _auth_findings(report, "tools-json://") == []


# --- framework mapping --------------------------------------------------------


def test_maps_to_owasp_mcp07() -> None:
    mcp = [r for r in refs_for(_ID) if r.framework is Framework.OWASP_MCP]
    assert [(r.ref, r.title) for r in mcp] == [
        ("MCP07", "Insufficient Authentication & Authorization")
    ]


def test_atlas_cites_mcp07_for_a_live_anonymous_server(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with FixtureServer() as srv:
        target = f"127.0.0.1:{srv.port}/mcp"
        cli.main(
            [
                "atlas",
                "--root",
                str(tmp_path),
                "--inspect-live-tools",
                "--live-tools-target",
                target,
            ]
        )
    captured = capsys.readouterr()
    assert "note: --inspect-live-tools" in captured.err  # disclosed, as in scan
    assert _ID in captured.out
    assert "OWASP MCP Top 10 MCP07 — Insufficient Authentication & Authorization" in captured.out
