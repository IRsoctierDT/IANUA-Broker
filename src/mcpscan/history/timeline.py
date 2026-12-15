# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Views over a verified history: lifecycle per fact and drift between points.

Pure functions of a :class:`~mcpscan.history.model.History`. Change detection is
delegated to :func:`mcpscan.drift.diff_snapshots`, so history drift has exactly
the semantics of ``mcpscan diff`` — including its regression rules (a control
that disappears surfaces as a new finding; lost inspection visibility is a
regression) and its compatibility rules. There is no second differ.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..drift.diff import diff_snapshots
from ..drift.model import ChangeType, DriftReport, FactKind
from .model import History, HistoryEntry, HistorySelectionError


@dataclass(frozen=True)
class FactLifecycle:
    """When one fact (asset, server, finding or tool) was first and last recorded.

    ``change_count`` counts the recorded steps at which the fact's detail
    changed; ``present`` says whether the newest entry still holds it.
    """

    kind: FactKind
    key: str
    summary: str
    first_seq: int
    first_seen: str
    last_seq: int
    last_seen: str
    seen_count: int
    change_count: int
    present: bool


@dataclass(frozen=True)
class StepSummary:
    """One recorded entry and how it differs from the entry before it."""

    seq: int
    recorded_at: str
    entry_hash: str
    facts: int
    changes: int
    regressions: int
    improvements: int


@dataclass(frozen=True)
class Timeline:
    """The whole history as steps plus one lifecycle per fact ever recorded."""

    schema_version: str
    scope: tuple[str, ...]
    head: str
    steps: tuple[StepSummary, ...] = field(default_factory=tuple)
    lifecycles: tuple[FactLifecycle, ...] = field(default_factory=tuple)


def select_entry(history: History, seq: int) -> HistoryEntry:
    """The entry with sequence number ``seq`` (1-based).

    Raises:
        HistorySelectionError: if the store has no such entry.
    """
    if seq < 1 or seq > len(history.entries):
        raise HistorySelectionError(
            f"history has no entry #{seq} (it holds {len(history.entries)})"
        )
    return history.entries[seq - 1]


def drift_between(history: History, from_seq: int, to_seq: int) -> DriftReport:
    """Drift from entry ``from_seq`` to entry ``to_seq`` (older to newer).

    Raises:
        HistorySelectionError: if either entry is missing or the range is not
            strictly forward — a reversed diff would label fixes as regressions.
    """
    if from_seq >= to_seq:
        raise HistorySelectionError(
            f"history drift needs an older and a newer entry (got #{from_seq} to #{to_seq})"
        )
    older = select_entry(history, from_seq)
    newer = select_entry(history, to_seq)
    return diff_snapshots(older.snapshot, newer.snapshot)


def build_timeline(history: History) -> Timeline:
    """Fold a history into per-step summaries and per-fact lifecycles."""
    steps: list[StepSummary] = []
    seen: dict[str, FactLifecycle] = {}
    previous: HistoryEntry | None = None
    for entry in history.entries:
        changed_keys: set[str] = set()
        changes = regressions = improvements = 0
        if previous is not None:
            report = diff_snapshots(previous.snapshot, entry.snapshot)
            changes = len(report.entries)
            regressions = len(report.regressions)
            improvements = len(report.improvements)
            changed_keys = {e.key for e in report.entries if e.change is ChangeType.CHANGED}
        steps.append(
            StepSummary(
                seq=entry.seq,
                recorded_at=entry.recorded_at,
                entry_hash=entry.entry_hash,
                facts=len(entry.snapshot.facts),
                changes=changes,
                regressions=regressions,
                improvements=improvements,
            )
        )
        for fact in entry.snapshot.facts:
            known = seen.get(fact.key)
            if known is None:
                seen[fact.key] = FactLifecycle(
                    kind=fact.kind,
                    key=fact.key,
                    summary=fact.summary,
                    first_seq=entry.seq,
                    first_seen=entry.recorded_at,
                    last_seq=entry.seq,
                    last_seen=entry.recorded_at,
                    seen_count=1,
                    change_count=0,
                    present=False,
                )
                continue
            seen[fact.key] = FactLifecycle(
                kind=known.kind,
                key=known.key,
                summary=fact.summary,
                first_seq=known.first_seq,
                first_seen=known.first_seen,
                last_seq=entry.seq,
                last_seen=entry.recorded_at,
                seen_count=known.seen_count + 1,
                change_count=known.change_count + (1 if fact.key in changed_keys else 0),
                present=False,
            )
        previous = entry

    newest = len(history.entries)
    lifecycles = sorted(
        (
            FactLifecycle(
                kind=life.kind,
                key=life.key,
                summary=life.summary,
                first_seq=life.first_seq,
                first_seen=life.first_seen,
                last_seq=life.last_seq,
                last_seen=life.last_seen,
                seen_count=life.seen_count,
                change_count=life.change_count,
                present=life.last_seq == newest,
            )
            for life in seen.values()
        ),
        key=lambda life: (life.kind.value, life.key),
    )
    return Timeline(
        schema_version=history.schema_version,
        scope=history.scope,
        head=history.head,
        steps=tuple(steps),
        lifecycles=tuple(lifecycles),
    )
