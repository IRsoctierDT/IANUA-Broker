# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""File edge of the history store (ADR-19): bounded read, atomic append.

The pure logic lives in ``store``; this module only moves bytes. The store is
read through :func:`mcpscan.io_safe.safe_read_text` (size cap, regular files
only) and written through :func:`mcpscan.report.writer.replace_private`
(owner-only, atomic, single writer). A store that cannot be read or verified is
an error — it is never treated as empty and never overwritten.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from ..drift.model import Snapshot
from ..io_safe import SafeReadError, safe_read_text
from ..report.writer import ReplaceInProgressError, replace_private
from .model import MAX_STORE_BYTES, History, HistoryEntry, HistoryError, HistoryScopeError
from .store import append_snapshot, empty_history, normalize_scope, parse_history, render_history
from .store import require_head as _require_head


class HistoryAccessError(HistoryError):
    """The store file cannot be read or written safely."""


@dataclass(frozen=True)
class RecordResult:
    """The outcome of one append: the new history and what preceded the entry."""

    history: History
    entry: HistoryEntry
    previous: HistoryEntry | None
    created: bool


def _refuse_symlink(path: Path) -> None:
    # A store reached through a symlink could be redirected to another file
    # between runs; the operator names the real file.
    if path.is_symlink():
        raise HistoryAccessError(f"{path} is a symbolic link; name the history file itself")


def load_history(path: Path, *, expect_head: str | None = None) -> History:
    """Read and fully verify the store at ``path``.

    Raises:
        HistoryAccessError: missing, unreadable, oversized, a symlink, or not a
            regular file.
        HistoryError: any format or integrity failure (see ``store``), or a head
            that differs from ``expect_head``.
    """
    _refuse_symlink(path)
    try:
        text = safe_read_text(path, path.parent, max_bytes=MAX_STORE_BYTES)
    except SafeReadError as exc:
        raise HistoryAccessError(f"cannot read history {path}: {exc}") from exc
    history = parse_history(text)
    if expect_head is not None:
        _require_head(history, expect_head)
    return history


def record_snapshot(
    path: Path,
    snapshot: Snapshot,
    *,
    scope: tuple[str, ...],
    recorded_at: str,
    expect_head: str | None = None,
) -> RecordResult:
    """Append ``snapshot`` to the store at ``path``, creating the store if absent.

    The existing store is verified in full first; if that fails, nothing is
    written. ``expect_head`` (when given) must match the head *before* the
    append — for a store that does not exist yet it can never match, so a
    deleted store is not silently restarted.

    Raises:
        HistoryScopeError: this run collected different surfaces than the store
            was created with.
        HistoryAccessError: the file or its directory cannot be used.
        HistoryError: verification, bounds or ordering failure.
    """
    wanted = normalize_scope(scope)
    _refuse_symlink(path)
    outcome: list[RecordResult] = []

    def build() -> str:
        created = not os.path.lexists(path)
        if created:
            if expect_head is not None:
                raise HistoryAccessError(
                    f"{path} does not exist but a head was expected: the store was "
                    "removed (refusing to start a new one in its place)"
                )
            current = empty_history(wanted)
        else:
            current = load_history(path, expect_head=expect_head)
            if current.scope != wanted:
                raise HistoryScopeError(
                    f"{path} records {'+'.join(current.scope)} but this run collected "
                    f"{'+'.join(wanted)}; use the same options as the first recording, "
                    "or a separate store"
                )
        updated = append_snapshot(current, snapshot, recorded_at=recorded_at)
        text = render_history(updated)
        outcome.append(
            RecordResult(
                history=updated,
                entry=updated.entries[-1],
                previous=current.entries[-1] if current.entries else None,
                created=created,
            )
        )
        return text

    try:
        replace_private(path, build)
    except ReplaceInProgressError as exc:
        raise HistoryAccessError(str(exc)) from exc
    except OSError as exc:
        raise HistoryAccessError(f"cannot write history {path}: {exc}") from exc
    return outcome[0]
