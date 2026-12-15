# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""History renderers: terminal and byte-stable JSON.

Recorded strings (summaries, keys) originate in scanned configs and live tool
lists, so the terminal view passes every one through ``inert_text``.
"""

from __future__ import annotations

import json

from ..drift.model import DriftReport, FactKind
from ..drift.render import render_json_drift, render_terminal_drift
from ..report import inert_text
from .model import HistoryEntry
from .timeline import FactLifecycle, Timeline

# The timeline/drift JSON payload shape (distinct from the store's own schema).
_HISTORY_JSON_SCHEMA_VERSION = "1.0"

_SECTIONS: tuple[tuple[FactKind, str], ...] = (
    (FactKind.ASSET, "Assets"),
    (FactKind.SERVER, "Servers"),
    (FactKind.TOOL, "Tools"),
    (FactKind.FINDING, "Findings"),
)


def _life_line(life: FactLifecycle) -> str:
    state = "present" if life.present else "gone   "
    line = (
        f"  [{state}] {inert_text(life.summary)}  "
        f"first #{life.first_seq} {life.first_seen}  last #{life.last_seq} {life.last_seen}"
    )
    if life.change_count:
        line += f"  changed {life.change_count}x"
    return line


def render_terminal_timeline(timeline: Timeline) -> str:
    """Human-readable history: recorded steps, then first/last seen per fact."""
    scope = "+".join(timeline.scope)
    lines = [
        f"IANUA-Broker — history: {len(timeline.steps)} snapshot(s), scope {scope}",
        f"head: {timeline.head}",
    ]
    if not timeline.steps:
        lines.append("  No snapshots recorded.")
        return "\n".join(lines) + "\n"

    lines.append("")
    lines.append("Snapshots")
    for step in timeline.steps:
        line = f"  #{step.seq}  {step.recorded_at}  {step.facts} fact(s)"
        if step.seq > 1:
            line += (
                f"  {step.changes} change(s): {step.regressions} regression(s), "
                f"{step.improvements} improvement(s)"
            )
        lines.append(line)

    for kind, label in _SECTIONS:
        group = [life for life in timeline.lifecycles if life.kind is kind]
        if not group:
            continue
        present = sum(1 for life in group if life.present)
        lines.append("")
        lines.append(f"{label} ({present} present, {len(group) - present} gone)")
        lines.extend(_life_line(life) for life in group)
    return "\n".join(lines) + "\n"


def _life_to_dict(life: FactLifecycle) -> dict[str, object]:
    return {
        "kind": life.kind.value,
        "key": life.key,
        "summary": life.summary,
        "first_seq": life.first_seq,
        "first_seen": life.first_seen,
        "last_seq": life.last_seq,
        "last_seen": life.last_seen,
        "seen_count": life.seen_count,
        "change_count": life.change_count,
        "present": life.present,
    }


def render_json_timeline(timeline: Timeline) -> str:
    """Stable, machine-readable history timeline."""
    payload = {
        "schema_version": _HISTORY_JSON_SCHEMA_VERSION,
        "store_schema_version": timeline.schema_version,
        "scope": list(timeline.scope),
        "head": timeline.head,
        "snapshots": [
            {
                "seq": s.seq,
                "recorded_at": s.recorded_at,
                "hash": s.entry_hash,
                "facts": s.facts,
                "changes": s.changes,
                "regressions": s.regressions,
                "improvements": s.improvements,
            }
            for s in timeline.steps
        ],
        "lifecycles": [_life_to_dict(life) for life in timeline.lifecycles],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _point(entry: HistoryEntry) -> dict[str, object]:
    return {"seq": entry.seq, "recorded_at": entry.recorded_at, "hash": entry.entry_hash}


def render_terminal_history_drift(
    older: HistoryEntry, newer: HistoryEntry, report: DriftReport
) -> str:
    """Drift between two recorded points, in the ``mcpscan diff`` format."""
    header = (
        f"history drift: #{older.seq} ({older.recorded_at}) -> #{newer.seq} ({newer.recorded_at})\n"
    )
    return header + render_terminal_drift(report)


def render_json_history_drift(older: HistoryEntry, newer: HistoryEntry, report: DriftReport) -> str:
    """Stable JSON for drift between two recorded points."""
    payload = {
        "schema_version": _HISTORY_JSON_SCHEMA_VERSION,
        "from": _point(older),
        "to": _point(newer),
        "drift": json.loads(render_json_drift(report)),
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
