# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Scorecard renderers: terminal and stable JSON.

Everything printed comes from static tables (framework ids, titles, check ids,
flag names) or from counts, so no scanned or remote text reaches the output.
"""

from __future__ import annotations

import json

from ..atlas.model import framework_label
from .model import (
    Activation,
    ControlRow,
    FrameworkCard,
    Scorecard,
    Status,
    activation_hint,
)

COMPLIANCE_SCHEMA_VERSION = "1.0"

DISCLAIMER = (
    "Not a compliance attestation. Each row reports what mcpscan's own checks "
    "found for a framework item; no findings is not proof of compliance."
)

_LABELS: dict[Status, str] = {
    Status.FINDINGS: "FINDINGS",
    Status.NO_FINDINGS: "NO FINDINGS",
    Status.PARTIAL: "PARTLY RUN",
    Status.NOT_ASSESSED: "NOT ASSESSED",
    Status.NO_CHECK: "NO CHECK",
}
_SUMMARY_WORDS: dict[Status, str] = {
    Status.FINDINGS: "with findings",
    Status.NO_FINDINGS: "no findings",
    Status.PARTIAL: "partly run",
    Status.NOT_ASSESSED: "not assessed",
    Status.NO_CHECK: "no check",
}
_WIDTH = max(len(v) for v in _LABELS.values())


def _scope_lines(scope: frozenset[Activation]) -> list[str]:
    ran = [activation_hint(a) for a in Activation if a in scope]
    skipped = [activation_hint(a) for a in Activation if a not in scope]
    lines = [f"  Inspections run: {'; '.join(ran)}"]
    if skipped:
        lines.append(f"  Not run:         {'; '.join(skipped)}")
    return lines


def _detail(row: ControlRow) -> str:
    ran = len(row.checks) - len(row.checks_not_run)
    if row.status is Status.NO_CHECK:
        return "mcpscan has no check for this item"
    if row.status is Status.FINDINGS:
        worst = row.worst_severity.value.upper() if row.worst_severity else "?"
        text = f"{row.finding_count} finding(s), worst {worst}"
        if row.accepted_count:
            text += f", {row.accepted_count} accepted"
        text += f": {', '.join(row.finding_ids)}"
        if row.checks_not_run:
            text += f" ({ran} of {len(row.checks)} checks ran)"
        return text
    text = f"{ran} of {len(row.checks)} checks ran"
    if row.needs:
        text += f"; not run: {'; '.join(row.needs)}"
    return text


def _summary(card: FrameworkCard) -> str:
    parts = [f"{card.count(s)} {_SUMMARY_WORDS[s]}" for s in Status if card.count(s)]
    return " · ".join(parts) if parts else "no items"


def render_terminal_scorecard(card: Scorecard) -> str:
    """The scorecard as plain text."""
    lines = ["IANUA-Broker — compliance scorecard", f"  {DISCLAIMER}"]
    lines += _scope_lines(card.scope)
    if card.incomplete_sources:
        lines.append(
            f"  Warning: {card.incomplete_sources} source(s) could not be fully "
            "inspected, so a NO FINDINGS row may be missing findings."
        )
    if card.unmapped_findings:
        lines.append(
            f"  Note: {card.unmapped_findings} finding(s) have no framework mapping "
            "and appear on no row."
        )
    for fw in card.frameworks:
        lines.append("")
        scope_note = (
            f"all {len(fw.rows)} items"
            if fw.closed
            else f"{len(fw.rows)} cited techniques only; the framework has no fixed list"
        )
        lines.append(f"▶ {framework_label(fw.framework)} ({scope_note}) — {_summary(fw)}")
        for row in fw.rows:
            lines.append(
                f"  [{_LABELS[row.status]:{_WIDTH}}] {row.ref} {row.title} — {_detail(row)}"
            )
    return "\n".join(lines) + "\n"


def _row_dict(row: ControlRow) -> dict[str, object]:
    return {
        "ref": row.ref,
        "title": row.title,
        "status": row.status.value,
        "checks": list(row.checks),
        "checks_not_run": list(row.checks_not_run),
        "needs": list(row.needs),
        "finding_count": row.finding_count,
        "accepted_count": row.accepted_count,
        "worst_severity": row.worst_severity.value if row.worst_severity else None,
        "finding_ids": list(row.finding_ids),
    }


def render_json_scorecard(card: Scorecard) -> str:
    """Stable JSON for the scorecard."""
    payload = {
        "schema_version": COMPLIANCE_SCHEMA_VERSION,
        "disclaimer": DISCLAIMER,
        "scope": {
            "run": [a.value for a in Activation if a in card.scope],
            "not_run": [a.value for a in Activation if a not in card.scope],
        },
        "incomplete_sources": card.incomplete_sources,
        "unmapped_findings": card.unmapped_findings,
        "frameworks": [
            {
                "framework": fw.framework.value,
                "framework_label": framework_label(fw.framework),
                "closed_list": fw.closed,
                "summary": {s.value: fw.count(s) for s in Status},
                "items": [_row_dict(r) for r in fw.rows],
            }
            for fw in card.frameworks
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"
