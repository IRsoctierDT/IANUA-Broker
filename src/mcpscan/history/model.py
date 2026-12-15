# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Pure model for the opt-in posture history store (ADR-19).

A :class:`History` is an append-only sequence of dated drift
:class:`~mcpscan.drift.Snapshot` s. Each :class:`HistoryEntry` carries the hash
of the entry before it, so removing, reordering or editing any recorded entry
breaks the chain and the store is refused as a whole.

Frozen, no I/O, no clock. Like a baseline, a history holds only posture facts:
ids, digests and locations — never a secret value (see ``drift.snapshot``).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..drift.model import Snapshot

HISTORY_SCHEMA_VERSION = "1.0"

# Hard bounds. A store that would exceed one is refused, never pruned: silently
# dropping old entries would be indistinguishable from the truncation the chain
# exists to detect. The operator starts a new store instead.
MAX_ENTRIES = 366
MAX_STORE_BYTES = 16 * 1024 * 1024
MAX_FACTS_PER_ENTRY = 20_000
MAX_STRING_CHARS = 4096
MAX_DETAIL_KEYS = 64

# What a recording run collected. Fixed when the store is created and bound into
# the chain: comparing a snapshot taken with the inventory against one taken
# without would report every asset as removed.
SCOPE_TOKENS: tuple[str, ...] = ("posture", "inventory", "live_tools")

# Domain separation for the hash that anchors the first entry to the header.
GENESIS_PREFIX = "mcpscan-history"


class HistoryError(Exception):
    """Base class: the history store cannot be used. Callers fail closed."""


class HistoryFormatError(HistoryError):
    """The store is not a well-formed history of a supported schema version."""


class HistoryIntegrityError(HistoryError):
    """The hash chain, an entry hash or the expected head does not verify."""


class HistoryFullError(HistoryError):
    """Appending would exceed a hard bound; nothing is dropped to make room."""


class HistoryScopeError(HistoryError):
    """The run collected different surfaces than the store was created with."""


class HistorySelectionError(HistoryError):
    """A requested entry does not exist in the store."""


@dataclass(frozen=True)
class HistoryEntry:
    """One recorded snapshot and its place in the chain.

    ``recorded_at`` is supplied by the caller (the CLI reads the clock once);
    ``entry_hash`` covers the sequence number, the timestamp, the previous hash
    and every fact including its summary.
    """

    seq: int
    recorded_at: str
    snapshot: Snapshot
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class History:
    """A verified history. Constructed only by ``store`` after verification."""

    schema_version: str
    scope: tuple[str, ...]
    genesis: str
    entries: tuple[HistoryEntry, ...] = field(default_factory=tuple)

    @property
    def head(self) -> str:
        """Hash of the newest entry (the genesis hash for an empty store)."""
        return self.entries[-1].entry_hash if self.entries else self.genesis
