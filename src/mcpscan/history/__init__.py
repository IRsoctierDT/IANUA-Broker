# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Opt-in posture history (ADR-19): a local, operator-named, hash-chained store.

``mcpscan`` stays stateless unless the operator names a store path. The store
holds dated :class:`~mcpscan.drift.Snapshot` s — the same secret-free facts a
baseline holds — appended under a hash chain, so the persistent inventory
(first seen / last seen) and drift between any two recorded points are computed
from data whose integrity is verified, fail closed, on every read.
"""

from .model import (
    GENESIS_PREFIX,
    HISTORY_SCHEMA_VERSION,
    MAX_ENTRIES,
    MAX_FACTS_PER_ENTRY,
    MAX_STORE_BYTES,
    SCOPE_TOKENS,
    History,
    HistoryEntry,
    HistoryError,
    HistoryFormatError,
    HistoryFullError,
    HistoryIntegrityError,
    HistoryScopeError,
    HistorySelectionError,
)
from .store import (
    append_snapshot,
    empty_history,
    parse_history,
    render_history,
    require_head,
)
from .timeline import (
    FactLifecycle,
    StepSummary,
    Timeline,
    build_timeline,
    drift_between,
    select_entry,
)

__all__ = [
    "GENESIS_PREFIX",
    "HISTORY_SCHEMA_VERSION",
    "MAX_ENTRIES",
    "MAX_FACTS_PER_ENTRY",
    "MAX_STORE_BYTES",
    "SCOPE_TOKENS",
    "FactLifecycle",
    "History",
    "HistoryEntry",
    "HistoryError",
    "HistoryFormatError",
    "HistoryFullError",
    "HistoryIntegrityError",
    "HistoryScopeError",
    "HistorySelectionError",
    "StepSummary",
    "Timeline",
    "append_snapshot",
    "build_timeline",
    "drift_between",
    "empty_history",
    "parse_history",
    "render_history",
    "require_head",
    "select_entry",
]
