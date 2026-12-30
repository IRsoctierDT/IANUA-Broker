# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Atlas renderers: framework-annotated findings and the reference matrix.

Two views:

- **annotated** — a scan's findings, each carrying its framework citations
  (what an assessor pastes into a report).
- **matrix** — the full static check-id → framework reference table, no scan
  needed (what a reviewer audits).

Pure functions over the frozen domain + mapping models, same conventions as the
scan renderers (path relativization, stable JSON).
"""

from __future__ import annotations

import json

from ..domain import Report
from ..report import RenderOptions, display_path, inert_text
from ..report.common import acceptance_dict, acceptance_str
from .cvss import cvss_for, cvss_variants, unscored_reason
from .model import MAPPINGS, FrameworkRef, framework_label, refs_for

# "1.1": findings gained the optional "acceptance" and "cvss" objects, and the
# payload gained "cvss_matrix".
ATLAS_SCHEMA_VERSION = "1.1"


def _ref_line(ref: FrameworkRef) -> str:
    return f"{framework_label(ref.framework)} {ref.ref} — {ref.title}"


def _unscored_line(check_id: str) -> str:
    reason = unscored_reason(check_id)
    return f"CVSS not scored — {reason}" if reason else "CVSS not scored"


def render_terminal_atlas(report: Report, opts: RenderOptions) -> str:
    """The scan's findings, each annotated with its framework citations."""
    total = sum(len(s.findings) for s in report.servers)
    lines = [f"IANUA-Broker — atlas: {total} finding(s) mapped"]

    if total == 0:
        lines.append("  No findings — nothing to map.")
        return "\n".join(lines) + "\n"

    for server in report.servers:
        if not server.findings:
            continue
        lines.append("")
        lines.append(f"▶ {inert_text(display_path(server.id, opts))}")
        for finding in server.findings:
            lines.append(
                f"  [{finding.severity.value.upper():8}] "
                f"{inert_text(finding.id)}: {inert_text(finding.title)}"
            )
            if finding.acceptance is not None:
                lines.append(
                    f"             accept: {inert_text(acceptance_str(finding.acceptance))}"
                )
            refs = refs_for(finding.id)
            if not refs:
                lines.append("             (no framework mapping)")
            for ref in refs:
                lines.append(f"             ↳ {_ref_line(ref)}")
            score = cvss_for(finding)
            if score is not None:
                lines.append(f"             ↳ {score.label}")
            else:
                lines.append(f"             ↳ {_unscored_line(finding.id)}")
    return "\n".join(lines) + "\n"


def render_terminal_matrix() -> str:
    """The full static reference matrix (no scan involved)."""
    lines = ["IANUA-Broker — atlas reference matrix"]
    for check_id in sorted(MAPPINGS):
        lines.append("")
        lines.append(f"▶ {check_id}")
        for ref in MAPPINGS[check_id]:
            lines.append(f"  {_ref_line(ref)}")
        variants = cvss_variants(check_id)
        for score in variants:
            lines.append(f"  {score.label}")
        if not variants:
            lines.append(f"  {_unscored_line(check_id)}")
    return "\n".join(lines) + "\n"


def _ref_to_dict(ref: FrameworkRef) -> dict[str, str]:
    return {
        "framework": ref.framework.value,
        "framework_label": framework_label(ref.framework),
        "ref": ref.ref,
        "title": ref.title,
    }


def render_json_atlas(report: Report, opts: RenderOptions) -> str:
    """Stable JSON: mapped findings plus the full matrix for reference."""
    findings: list[dict[str, object]] = []
    for s in report.servers:
        for f in s.findings:
            entry: dict[str, object] = {
                "id": f.id,
                "severity": f.severity.value,
                "title": f.title,
                "server": display_path(s.id, opts),
                "location": display_path(f.location.path, opts),
                "mappings": [_ref_to_dict(r) for r in refs_for(f.id)],
            }
            if f.acceptance is not None:
                # Optional since schema_version 1.1, same shape as the scan JSON.
                entry["acceptance"] = acceptance_dict(f.acceptance)
            score = cvss_for(f)
            if score is not None:
                entry["cvss"] = score.to_dict()
            findings.append(entry)
    payload = {
        "schema_version": ATLAS_SCHEMA_VERSION,
        "findings": findings,
        "matrix": {cid: [_ref_to_dict(r) for r in refs] for cid, refs in sorted(MAPPINGS.items())},
        # Every score a check id can carry; an empty list comes with the reason.
        "cvss_matrix": {
            cid: {
                "scores": [s.to_dict() for s in cvss_variants(cid)],
                "unscored_reason": unscored_reason(cid),
            }
            for cid in sorted(MAPPINGS)
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"
