# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Safe report writing (ticket T-305, FR-R6).

The only place the tool writes to disk. Files are created with owner-only
permissions where the OS supports it, so a report containing findings is not
left world-readable.

:func:`replace_private` is the read-modify-write counterpart for the one file
the tool extends rather than overwrites (the opt-in history store, ADR-19).
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path


class ReplaceInProgressError(OSError):
    """Another writer holds (or left behind) the exclusive sibling file."""


def write_report(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` with owner-only (0600) permissions.

    On POSIX the file is opened with mode 0o600 from the start (no brief window
    where it is world-readable). On platforms without POSIX permissions the
    chmod is best-effort.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
    finally:
        # Ensure perms even if the file pre-existed with looser bits.
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover - non-POSIX best effort
            pass


def replace_private(path: Path, build: Callable[[], str]) -> str:
    """Atomically replace ``path`` with the text ``build()`` returns (mode 0600).

    The new content is written to an exclusively-created sibling file
    (``.<name>.mcpscan-tmp``), flushed to disk, and renamed over ``path``, so a
    reader sees the old file or the new one — never a half-written one — and a
    crash cannot truncate ``path``.

    The sibling doubles as a writer lock: it is created *before* ``build`` runs,
    so ``build`` may read ``path`` and derive the new content from it without
    another ``replace_private`` on the same path interleaving (no lost update).
    ``O_EXCL`` also refuses a pre-planted file or symlink at the sibling name.

    Args:
        path: The file to replace. Its directory must exist.
        build: Returns the full new content. If it raises, ``path`` is left
            untouched, the sibling is removed, and the exception propagates.

    Returns:
        The text that was written.

    Raises:
        ReplaceInProgressError: the sibling already exists — another writer is
            active, or an earlier run was killed mid-write. Never removed
            automatically: deleting a live writer's lock would lose its update.
        OSError: any other failure creating, writing or renaming.
    """
    tmp = path.with_name(f".{path.name}.mcpscan-tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(tmp, flags, 0o600)
    except FileExistsError as exc:
        raise ReplaceInProgressError(
            f"{tmp} exists: another mcpscan is writing {path.name}, or an earlier "
            "run was interrupted. Remove it only if no other mcpscan is running."
        ) from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            text = build()
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:  # pragma: no cover - already renamed or removed
            pass
        raise
    return text
