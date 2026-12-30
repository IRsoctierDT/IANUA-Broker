# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Self-contained HTML renderer (ticket T-303), laid out as the console view.

Emits a single ``.html`` string with **inline** CSS and **no external resource
references** (no CDN, no web fonts, no remote images) — so opening it offline
makes zero network calls (ADR-8, NFR-SEC1). Semantic markup + AA-contrast colors
(NFR-A11Y); the whole report is readable with no JavaScript, and it ships none.

The layout follows the console reference in ``docs/design/``: a posture tile per
dimension, a findings strip, a server-by-dimension matrix, then each server's
findings in full, each with the framework citations ``mcpscan atlas`` gives it. Every figure on the page is derived from the ``Report`` being
rendered; nothing is remembered between scans, so the reference design's trend
lines and "first seen" ages are deliberately absent rather than invented.
"""

from __future__ import annotations

from collections.abc import Iterable
from html import escape

from ..atlas.cvss import cvss_for, unscored_reason
from ..atlas.model import framework_label, refs_for
from ..domain import Dimension, Finding, Report, Server, Severity
from . import SEVERITY_ORDER, RenderOptions, inert_text
from .common import acceptance_str, location_str, ordered_findings, secret_str, server_grade

# Dimensions in the order the tiles and the matrix columns read left to right.
_DIMENSIONS: tuple[Dimension, ...] = (
    Dimension.EXPOSURE,
    Dimension.CREDENTIAL,
    Dimension.TOOL_SCOPE,
    Dimension.PINNING,
)
_DIMENSION_LABEL = {
    Dimension.EXPOSURE: "Exposure",
    Dimension.CREDENTIAL: "Credential",
    Dimension.TOOL_SCOPE: "Tool scope",
    Dimension.PINNING: "Pinning",
}
_SEVERITY_SHORT = {
    Severity.CRITICAL: "crit",
    Severity.HIGH: "high",
    Severity.MEDIUM: "med",
    Severity.LOW: "low",
    Severity.INFO: "info",
}

# Dark console palette. Every foreground below is at least 4.5:1 against the
# surface it sits on (WCAG AA); the print rules swap to dark-on-white so a
# printed or PDF-exported report does not depend on background ink.
_STYLE = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
       margin: 0; padding: 1.5rem; color: #e6edf3; background: #0f141b;
       line-height: 1.5; font-size: .9rem; }
h1, h2, h3 { margin: 0; font-weight: 700; }
.bar { display: flex; flex-wrap: wrap; align-items: center; gap: .75rem;
       border: 1px solid #2b3440; border-radius: .4rem; background: #151b24;
       padding: .6rem .9rem; }
.bar h1 { font-size: 1rem; }
.crumb { color: #9aa4af; }
.chip { border: 1px solid #2b3440; border-radius: .25rem; padding: .05rem .45rem;
        font-size: .78rem; color: #c9d1d9; text-transform: uppercase; letter-spacing: .04em; }
.chip-ok { border-color: #2ea043; color: #56d364; }
.chip-warn { border-color: #d29922; color: #e3b341; }
.label { color: #9aa4af; font-size: .72rem; text-transform: uppercase; letter-spacing: .08em; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(9.5rem, 1fr));
         gap: .6rem; margin: .8rem 0; }
.tile { border: 1px solid #2b3440; border-radius: .4rem; background: #151b24;
        padding: .6rem .8rem; }
.tile .big { font-size: 1.6rem; font-weight: 700; line-height: 1.3; }
.tile .sub { color: #9aa4af; font-size: .78rem; }
.grade { display: inline-block; min-width: 2.2rem; padding: .1rem .5rem;
         border-radius: .3rem; font-weight: 700; color: #fff; text-align: center; }
.grade-A { background: #1b7a3d; } .grade-B { background: #3a7a1b; }
.grade-C { background: #7a5b00; } .grade-D { background: #a85400; }
.grade-F { background: #b00020; }
.panel { border: 1px solid #2b3440; border-radius: .4rem; background: #151b24;
         margin: .8rem 0; padding: .8rem .9rem; }
.panel > h2 { font-size: .72rem; color: #9aa4af; text-transform: uppercase;
              letter-spacing: .08em; margin-bottom: .6rem; }
.strip { display: grid; grid-template-columns: repeat(auto-fill, minmax(15rem, 1fr));
         gap: .6rem; list-style: none; margin: 0; padding: 0; }
.card { border: 1px solid #2b3440; border-left-width: 3px; border-radius: .3rem;
        background: #0f141b; padding: .5rem .65rem; }
.card .top { display: flex; justify-content: space-between; gap: .5rem;
             color: #9aa4af; font-size: .74rem; }
.card .title { font-weight: 700; margin: .15rem 0; }
.card .where { color: #9aa4af; font-size: .78rem; word-break: break-all; }
.edge-critical { border-left-color: #ff7b72; } .edge-high { border-left-color: #ffa657; }
.edge-medium { border-left-color: #e3b341; } .edge-low { border-left-color: #79c0ff; }
.edge-info { border-left-color: #9aa4af; }
.sev { font-weight: 700; text-transform: uppercase; letter-spacing: .04em; }
.sev-critical { color: #ff7b72; } .sev-high { color: #ffa657; }
.sev-medium { color: #e3b341; } .sev-low { color: #79c0ff; } .sev-info { color: #9aa4af; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: .3rem .5rem; border-top: 1px solid #2b3440;
         vertical-align: top; }
thead th { border-top: 0; color: #9aa4af; font-size: .72rem; font-weight: 400;
           text-transform: uppercase; letter-spacing: .08em; }
tbody th { font-weight: 400; word-break: break-all; }
td.none { color: #9aa4af; }
.server > h2 { font-size: .95rem; color: #e6edf3; text-transform: none;
               letter-spacing: 0; word-break: break-all; }
.facts { display: flex; flex-wrap: wrap; gap: .4rem; margin: .4rem 0 .2rem; }
.finding { border-top: 1px solid #2b3440; padding: .75rem 0 .25rem; margin-top: .6rem; }
.finding h3 { font-size: .95rem; margin: .2rem 0 .4rem; }
.cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(17rem, 1fr));
        gap: .4rem 1.5rem; }
.meta { margin: .15rem 0; }
.meta code { background: #0f141b; border: 1px solid #2b3440; padding: .05rem .3rem;
             border-radius: .25rem; word-break: break-all; }
.refs { list-style: none; margin: .15rem 0 0; padding: 0; }
.refs li { margin: .15rem 0; }
.refs .fw { color: #9aa4af; }
.unmapped { color: #9aa4af; }
.empty { color: #56d364; font-weight: 600; }
footer { margin-top: 1.2rem; color: #9aa4af; font-size: .8rem; }
@media print {
  :root { color-scheme: light; }
  body { background: #fff; color: #111; }
  .bar, .tile, .panel, .card, .meta code { background: #fff; border-color: #bbb; }
  .crumb, .label, .tile .sub, .panel > h2, .card .top, .card .where, thead th,
  td.none, footer, .refs .fw, .unmapped { color: #444; }
  .server > h2 { color: #111; }
  .empty { color: #1b7a3d; }
  .chip, .chip-ok, .chip-warn { color: #111; border-color: #777; }
  .sev-critical { color: #b00020; } .sev-high { color: #a85400; }
  .sev-medium { color: #7a5b00; } .sev-low { color: #15607a; } .sev-info { color: #444; }
}
"""


def _safe(text: str) -> str:
    """Escape markup **and** defang invisible controls in an untrusted string.

    ``html.escape`` neutralizes markup, which stops script injection — but it
    leaves bidirectional and zero-width characters intact, and a browser honours
    those. A server name carrying U+202E therefore still reorders what a reviewer
    reads, in the artifact most likely to be forwarded to one. Escaping alone is
    the wrong boundary for a value the scanner does not own; every such value goes
    through :func:`~mcpscan.report.inert_text` first, exactly as it does on the
    terminal, so the two renderers cannot disagree about what "inert" means.
    """
    return escape(inert_text(text))


def _grade_badge(grade: str) -> str:
    g = escape(grade)
    return f'<span class="grade grade-{g}">{g}</span>'


def _all_findings(report: Report) -> list[Finding]:
    """Every finding in the report, most severe first, then by check id."""
    findings = [f for server in report.servers for f in server.findings]
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.id, f.location.path))


def _severity_breakdown(findings: Iterable[Finding]) -> str:
    """``1 crit · 3 high`` for the severities present, most severe first."""
    counts: dict[Severity, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    parts = [
        f"{counts[sev]} {_SEVERITY_SHORT[sev]}"
        for sev in sorted(counts, key=lambda sev: SEVERITY_ORDER[sev])
    ]
    return " · ".join(parts)


def _points(findings: Iterable[Finding]) -> int:
    """Rubric points these findings deduct (the sum the scorer subtracts from 100)."""
    return sum(f.severity.weight for f in findings)


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _tile(label: str, big: str, sub: str) -> str:
    return (
        '<div class="tile">'
        f'<div class="label">{escape(label)}</div>'
        f'<div class="big">{big}</div>'
        f'<div class="sub">{escape(sub)}</div>'
        "</div>"
    )


def _tiles(report: Report, findings: list[Finding]) -> str:
    """Overall posture, open findings, then one tile per graded dimension."""
    tiles = [
        _tile(
            "Overall posture",
            _grade_badge(report.overall_grade),
            f"across {_count(len(report.servers), 'server')}",
        ),
        _tile(
            "Open findings",
            str(len(findings)),
            _severity_breakdown(findings) or "none",
        ),
    ]
    for dim in _DIMENSIONS:
        grade = report.dimension_grades.get(dim)
        if grade is None:
            continue
        in_dim = [f for f in findings if f.dimension is dim]
        points = _points(in_dim)
        sub = _count(len(in_dim), "finding")
        if points:
            sub += f" · -{points} pts"
        tiles.append(_tile(_DIMENSION_LABEL[dim], _grade_badge(grade), sub))
    return f'<section class="tiles" aria-label="Posture summary">{"".join(tiles)}</section>'


def _strip(findings: list[Finding], opts: RenderOptions) -> str:
    """One compact card per finding, so the whole exposure reads at a glance."""
    cards = []
    for finding in findings:
        sev = finding.severity.value
        cards.append(
            f'<li class="card edge-{sev}">'
            f'<div class="top"><span>{_safe(finding.id)}</span>'
            f'<span class="sev sev-{sev}">{escape(sev)}</span></div>'
            f'<div class="title">{_safe(finding.title)}</div>'
            f'<div class="where">{_safe(location_str(finding, opts))}</div>'
            "</li>"
        )
    return (
        f'<section class="panel"><h2>Findings</h2><ul class="strip">{"".join(cards)}</ul></section>'
    )


def _matrix_cell(findings: list[Finding]) -> str:
    if not findings:
        return '<td class="none">-</td>'
    worst = min(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity.value
    return f'<td><span class="sev sev-{worst}">{len(findings)} {escape(worst)}</span></td>'


def _matrix(report: Report) -> str:
    """Every scanned server against the four dimensions, clean servers included."""
    head = "".join(f'<th scope="col">{escape(_DIMENSION_LABEL[d])}</th>' for d in _DIMENSIONS)
    rows = []
    for server in report.servers:
        cells = "".join(
            _matrix_cell([f for f in server.findings if f.dimension is dim]) for dim in _DIMENSIONS
        )
        note = " (inspection incomplete)" if server.inspection_incomplete else ""
        rows.append(
            f'<tr><th scope="row">{_safe(server.id)}{escape(note)}</th>'
            f"<td>{_grade_badge(server_grade(server))}</td>{cells}</tr>"
        )
    return (
        '<section class="panel"><h2>Servers by dimension</h2>'
        '<table><thead><tr><th scope="col">Server</th><th scope="col">Grade</th>'
        f"{head}</tr></thead><tbody>{''.join(rows)}</tbody></table></section>"
    )


def _server_facts(server: Server) -> str:
    """What the scan observed about the server itself, as chips."""
    chips = [f'<span class="chip">{escape(server.state.value)}</span>']
    chips.append(f'<span class="chip">{"running" if server.running else "not running"}</span>')
    if server.bind_addr is not None:
        bind = server.bind_addr if server.port is None else f"{server.bind_addr}:{server.port}"
        chips.append(f'<span class="chip">bind {_safe(bind)}</span>')
    if server.inspection_incomplete:
        chips.append('<span class="chip chip-warn">inspection incomplete</span>')
    return f'<div class="facts">{"".join(chips)}</div>'


def _cvss(finding: Finding) -> str:
    """The mcpscan-assigned CVSS base score, or the reason there is none."""
    label = '<div class="label">CVSS v3.1 base · assigned by mcpscan</div>'
    score = cvss_for(finding)
    if score is None:
        reason = unscored_reason(finding.id) or "no score assigned"
        return f'{label}<div class="meta unmapped">not scored: {escape(reason)}</div>'
    return (
        f'{label}<div class="meta">{score.score:.1f} {escape(score.rating)} '
        f"<code>{escape(score.vector)}</code></div>"
    )


def _citations(finding: Finding) -> str:
    """The frameworks this check id maps to, from the atlas's static table.

    The table cites a framework only where the match is direct, so a check may
    have no entry; that is said outright rather than left as an empty block a
    reader could take for a rendering fault.
    """
    label = '<div class="label">Framework citations · mcpscan atlas</div>'
    refs = refs_for(finding.id)
    if not refs:
        return f'{label}<div class="meta unmapped">no framework mapping</div>'
    items = "".join(
        f'<li><span class="fw">{escape(framework_label(ref.framework))}</span> '
        f"{escape(ref.ref)} - {escape(ref.title)}</li>"
        for ref in refs
    )
    return f'{label}<ul class="refs">{items}</ul>'


def _finding_detail(finding: Finding, opts: RenderOptions) -> str:
    sev = finding.severity.value
    left = [
        '<div class="label">Why this matters</div>',
        f'<div class="meta">why: {_safe(finding.rationale)}</div>',
    ]
    left.append(f'<div class="meta">where: <code>{_safe(location_str(finding, opts))}</code></div>')
    secret = secret_str(finding.secret, opts)
    if secret is not None:
        left.append(f'<div class="meta">secret: <code>{_safe(secret)}</code></div>')
    right = [
        '<div class="label">Remediation · advise-only</div>',
        f'<div class="meta">fix: {_safe(finding.remediation)}</div>',
    ]
    if finding.acceptance is not None:
        right.append(f'<div class="meta">accept: {_safe(acceptance_str(finding.acceptance))}</div>')
    right.append(_cvss(finding))
    right.append(_citations(finding))
    return (
        '<div class="finding">'
        f'<div><span class="sev sev-{sev}">{escape(sev)}</span> '
        f'<span class="chip">{_safe(finding.id)}</span> '
        f'<span class="chip">{escape(_DIMENSION_LABEL[finding.dimension])}</span></div>'
        f"<h3>{_safe(finding.title)}</h3>"
        f'<div class="cols"><div>{"".join(left)}</div><div>{"".join(right)}</div></div>'
        "</div>"
    )


def render_html(report: Report, opts: RenderOptions | None = None) -> str:
    """Render a Report as a single self-contained HTML document."""
    opts = opts or RenderOptions()
    findings = _all_findings(report)
    parts: list[str] = []
    parts.append("<!doctype html>")
    parts.append('<html lang="en"><head><meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append("<title>IANUA-Broker report</title>")
    parts.append(f"<style>{_STYLE}</style></head><body>")

    if report.generated_with_online:
        egress = '<span class="chip chip-warn">online enrichment used</span>'
    else:
        egress = '<span class="chip chip-ok">offline · zero egress</span>'
    parts.append(
        '<header class="bar"><h1>IANUA-Broker</h1>'
        '<span class="crumb">mcpscan / report</span>'
        f"{egress}"
        f'<span class="chip">schema {_safe(report.schema_version)}</span>'
        '<span class="chip">read-only</span></header>'
    )
    parts.append(_tiles(report, findings))

    if findings:
        parts.append(_strip(findings, opts))
    else:
        parts.append('<p class="empty">No findings. Your scanned MCP setup looks clean.</p>')

    if report.servers:
        parts.append(_matrix(report))

    for server in report.servers:
        if not server.findings:
            continue
        parts.append('<section class="panel server">')
        parts.append(f"<h2>{_grade_badge(server_grade(server))} {_safe(server.id)}</h2>")
        parts.append(_server_facts(server))
        parts.extend(_finding_detail(finding, opts) for finding in ordered_findings(server))
        parts.append("</section>")

    parts.append(
        "<footer>Generated locally and offline by IANUA-Broker. No data left this machine.</footer>"
    )
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"
