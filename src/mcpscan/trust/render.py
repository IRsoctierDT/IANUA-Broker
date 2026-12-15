# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Trust renderers: terminal (risky subjects first) and stable JSON."""

from __future__ import annotations

import json

from ..checks.least_privilege import GrantVerdict, ServerGrantAnalysis
from ..checks.live_tools import display_name
from ..report import RenderOptions, display_path, inert_text
from .model import TrustProfile, TrustReport


def _grant_lines(grant: GrantVerdict, opts: RenderOptions) -> list[str]:
    where = inert_text(display_path(grant.location, opts))
    head = f"    · {grant.source} {inert_text(display_name(grant.entry))}  ({where})"
    if grant.unused:
        return [head, "        names a tool this server does not advertise — remove the grant"]
    parts = [
        f"{len(grant.destructive)} destructive",
        f"{len(grant.write)} state-changing",
        f"{grant.read_only} read-only",
        f"{grant.undeclared} undeclared",
    ]
    lines = [head, f"        auto-approves {grant.covered} tool(s): " + ", ".join(parts)]
    for label, names in (("destructive", grant.destructive), ("state-changing", grant.write)):
        if names:
            shown = ", ".join(inert_text(display_name(n)) for n in names[:5])
            more = f" (+{len(names) - 5} more)" if len(names) > 5 else ""
            lines.append(f"        ⚠ {label}: {shown}{more} — require confirmation for these")
    return lines


def _least_privilege_lines(
    analyses: tuple[ServerGrantAnalysis, ...], opts: RenderOptions
) -> list[str]:
    """Auto-approval grants vs. declared tool effects, one block per manifest."""
    lines = ["", "Least privilege — auto-approval grants vs. the tools each server declares"]
    for analysis in analyses:
        name = inert_text(display_name(analysis.server_name))
        if not analysis.analysed:
            lines.append(
                f"▶ {name}: NOT ANALYSED — the tool list could not be used "
                f"({inert_text(analysis.error)}); no conclusion can be drawn"
            )
            continue
        lines.append(
            f"▶ {name}: {analysis.auto_approved} of {analysis.advertised} advertised "
            "tool(s) are auto-approved"
        )
        if not analysis.complete:
            lines.append(
                "    (tool list is incomplete: unused grants are not reported for this server)"
            )
        if analysis.truncated:
            lines.append("    (too many grants: only part of them was analysed)")
        if not analysis.grants:
            lines.append("    no auto-approval grant reaches this server's tools")
        for grant in analysis.grants:
            lines.extend(_grant_lines(grant, opts))
    lines.append(
        "  Effects are the server's own annotations: 'destructive' is an admission; "
        "'read-only' and 'undeclared' are not proof of safety."
    )
    return lines


def render_terminal_trust(report: TrustReport, opts: RenderOptions) -> str:
    """Human-readable trust report, lowest Trust Score first."""
    n_risky = len(report.risky)
    lines = [
        (
            f"IANUA-Broker — agent trust: {len(report.profiles)} tool(s), "
            f"overall {report.overall_grade}; {n_risky} with risk relationship(s)"
        )
    ]
    if not report.profiles:
        lines.append("  No MCP servers found to analyze.")

    for profile in sorted(report.profiles, key=lambda p: (p.score, p.subject)):
        where = display_path(profile.location, opts)
        lines.append("")
        lines.append(
            f"▶ {profile.server_name!r} [{profile.host}]  "
            f"Trust {profile.score}/100 (grade {profile.grade})"
        )
        lines.append(f"    where: {where}")
        for factor in profile.present_factors:
            lines.append(f"    · {factor.factor.value}: {factor.detail} (+{factor.risk} risk)")
        for rel in profile.relationships:
            lines.append(f"    ⚠ {rel.id}: {rel.title}")
            lines.append(f"        {rel.rationale}")
    if report.least_privilege:
        lines.extend(_least_privilege_lines(report.least_privilege, opts))
    return "\n".join(lines) + "\n"


def _analysis_to_dict(analysis: ServerGrantAnalysis, opts: RenderOptions) -> dict[str, object]:
    return {
        "server_name": analysis.server_name,
        "manifest": display_path(analysis.manifest_url, opts),
        "analysed": analysis.analysed,
        "error": analysis.error,
        "complete": analysis.complete,
        "truncated": analysis.truncated,
        "advertised": analysis.advertised,
        "auto_approved": analysis.auto_approved,
        "grants": [
            {
                "entry": g.entry,
                "source": g.source,
                "location": display_path(g.location, opts),
                "broad": g.broad,
                "covered": g.covered,
                "destructive": list(g.destructive),
                "write": list(g.write),
                "read_only": g.read_only,
                "undeclared": g.undeclared,
                "unused": g.unused,
            }
            for g in analysis.grants
        ],
        "finding_ids": [f.id for f in analysis.findings],
    }


def _profile_to_dict(profile: TrustProfile, opts: RenderOptions) -> dict[str, object]:
    return {
        "subject": profile.subject,
        "server_name": profile.server_name,
        "host": profile.host,
        "location": display_path(profile.location, opts),
        "score": profile.score,
        "grade": profile.grade,
        "factors": [
            {"factor": f.factor.value, "risk": f.risk, "detail": f.detail, "present": f.present}
            for f in profile.factors
        ],
        "relationships": [
            {
                "id": r.id,
                "title": r.title,
                "rationale": r.rationale,
                "factors": [fac.value for fac in r.factors],
            }
            for r in profile.relationships
        ],
    }


def render_json_trust(report: TrustReport, opts: RenderOptions) -> str:
    """Stable, machine-readable trust JSON."""
    payload = {
        "schema_version": report.schema_version,
        "overall_grade": report.overall_grade,
        "profiles": [_profile_to_dict(p, opts) for p in report.profiles],
        "least_privilege": [_analysis_to_dict(a, opts) for a in report.least_privilege],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
