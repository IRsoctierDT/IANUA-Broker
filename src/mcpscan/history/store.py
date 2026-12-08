# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Parse, verify, extend and render a posture history (ADR-19). Pure: no I/O.

**What the chain proves, and what it does not.** Every entry's hash covers its
content and the hash of the entry before it; the first entry is anchored to a
hash of the header. Editing, removing or reordering any entry *other than by
rewriting everything after it* is therefore detected, and so is a file cut off
mid-way. What an unkeyed chain cannot detect on its own is a consistent rewrite:
whoever can replace the whole file can recompute every hash, and can drop the
newest entries (rollback). The answer is the same as for baselines — an anchor
outside the file. ``record`` prints the head hash; :func:`require_head` refuses
a store whose head is not the one the operator pinned.

**Strict by construction.** The input is hostile until verified: the JSON shape
is an allowlist (unknown keys, duplicate keys, wrong types, non-canonical order
and over-long values are all refused), nothing is coerced or repaired, and a
single failure refuses the whole store.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime

from ..drift.model import DRIFT_SCHEMA_VERSION, FactKind, PostureFact, Snapshot
from .model import (
    GENESIS_PREFIX,
    HISTORY_SCHEMA_VERSION,
    MAX_DETAIL_KEYS,
    MAX_ENTRIES,
    MAX_FACTS_PER_ENTRY,
    MAX_STORE_BYTES,
    MAX_STRING_CHARS,
    SCOPE_TOKENS,
    History,
    HistoryEntry,
    HistoryFormatError,
    HistoryFullError,
    HistoryIntegrityError,
    HistoryScopeError,
)

_TOOL = "ianua-broker"
_KIND = "posture-history"
_HEX64 = re.compile(r"[0-9a-f]{64}")
# One fixed UTC form, so string order is time order and nothing needs parsing
# leniently. ``datetime.fromisoformat`` then rejects impossible dates.
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00")

_TOP_KEYS = frozenset({"tool", "kind", "schema_version", "scope", "entries"})
_ENTRY_KEYS = frozenset({"seq", "recorded_at", "prev_hash", "hash", "facts"})
_FACT_KEYS = frozenset({"kind", "key", "summary", "detail"})


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )


def _sha256(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def normalize_scope(scope: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Validate a scope and return it in canonical order.

    Raises:
        HistoryScopeError: on an unknown or repeated token, or when ``posture``
            (always collected) is missing.
    """
    seen = set(scope)
    if len(seen) != len(scope) or not seen <= set(SCOPE_TOKENS) or "posture" not in seen:
        raise HistoryScopeError(f"invalid history scope {list(scope)!r}")
    return tuple(token for token in SCOPE_TOKENS if token in seen)


def genesis_hash(scope: tuple[str, ...]) -> str:
    """The hash the first entry chains to: binds schema version and scope."""
    return _sha256(
        {"domain": GENESIS_PREFIX, "schema_version": HISTORY_SCHEMA_VERSION, "scope": list(scope)}
    )


def empty_history(scope: tuple[str, ...]) -> History:
    """A new, empty history for runs that collect ``scope``."""
    canonical = normalize_scope(scope)
    return History(
        schema_version=HISTORY_SCHEMA_VERSION,
        scope=canonical,
        genesis=genesis_hash(canonical),
    )


def _fact_dicts(snapshot: Snapshot) -> list[dict[str, object]]:
    return [
        {"kind": f.kind.value, "key": f.key, "summary": f.summary, "detail": dict(f.detail)}
        for f in snapshot.facts
    ]


def entry_hash(seq: int, recorded_at: str, prev_hash: str, snapshot: Snapshot) -> str:
    """The chain hash of one entry: everything in it except the hash itself."""
    return _sha256(
        {
            "seq": seq,
            "recorded_at": recorded_at,
            "prev_hash": prev_hash,
            "facts": _fact_dicts(snapshot),
        }
    )


def _check_timestamp(value: str) -> None:
    if not _TIMESTAMP.fullmatch(value):
        raise HistoryFormatError(
            f"timestamp {value[:40]!r} is not UTC ISO-8601 (YYYY-MM-DDTHH:MM:SS+00:00)"
        )
    try:
        datetime.fromisoformat(value)
    except ValueError as exc:
        raise HistoryFormatError(f"timestamp {value!r} is not a real date/time") from exc


def _check_snapshot(snapshot: Snapshot) -> None:
    """Enforce the store's bounds and canonical order on a snapshot."""
    if snapshot.schema_version != DRIFT_SCHEMA_VERSION:
        raise HistoryFormatError(f"unsupported snapshot schema_version {snapshot.schema_version!r}")
    if len(snapshot.facts) > MAX_FACTS_PER_ENTRY:
        raise HistoryFullError(
            f"snapshot has {len(snapshot.facts)} facts (cap {MAX_FACTS_PER_ENTRY})"
        )
    previous: tuple[str, str] | None = None
    for fact in snapshot.facts:
        order = (fact.kind.value, fact.key)
        if previous is not None and order <= previous:
            raise HistoryFormatError(
                f"snapshot facts are not in canonical order or repeat a key: {fact.key[:80]!r}"
            )
        previous = order
        if len(fact.detail) > MAX_DETAIL_KEYS:
            raise HistoryFormatError(f"fact {fact.key[:80]!r} has too many detail keys")
        strings = [fact.key, fact.summary]
        for name, value in fact.detail:
            strings += [name, value]
        if not fact.key or any(len(s) > MAX_STRING_CHARS for s in strings):
            raise HistoryFormatError(
                f"fact {fact.key[:80]!r} has an empty key or an over-long value "
                f"(cap {MAX_STRING_CHARS} characters)"
            )


def append_snapshot(history: History, snapshot: Snapshot, *, recorded_at: str) -> History:
    """Return ``history`` extended by one entry. The input is not modified.

    Args:
        history: A verified history (from :func:`parse_history` or
            :func:`empty_history`).
        snapshot: The posture to record.
        recorded_at: UTC timestamp, ``YYYY-MM-DDTHH:MM:SS+00:00``. Supplied by the
            caller; this module never reads a clock.

    Raises:
        HistoryFullError: the store already holds :data:`MAX_ENTRIES`, or the
            snapshot exceeds the per-entry fact cap.
        HistoryFormatError: the timestamp or the snapshot is not storable.
        HistoryIntegrityError: ``recorded_at`` is earlier than the newest entry
            (a clock that went backwards would corrupt first/last-seen order).
    """
    if len(history.entries) >= MAX_ENTRIES:
        raise HistoryFullError(
            f"history already holds {MAX_ENTRIES} entries; start a new store "
            "(entries are never dropped to make room)"
        )
    _check_timestamp(recorded_at)
    _check_snapshot(snapshot)
    if history.entries and recorded_at < history.entries[-1].recorded_at:
        raise HistoryIntegrityError(
            f"refusing to record at {recorded_at}: the newest entry is dated "
            f"{history.entries[-1].recorded_at} (clock went backwards?)"
        )
    seq = len(history.entries) + 1
    prev = history.head
    entry = HistoryEntry(
        seq=seq,
        recorded_at=recorded_at,
        snapshot=snapshot,
        prev_hash=prev,
        entry_hash=entry_hash(seq, recorded_at, prev, snapshot),
    )
    return History(
        schema_version=history.schema_version,
        scope=history.scope,
        genesis=history.genesis,
        entries=(*history.entries, entry),
    )


def render_history(history: History) -> str:
    """Byte-stable JSON for a history: same history, same bytes.

    Raises:
        HistoryFullError: the rendered store would exceed :data:`MAX_STORE_BYTES`.
    """
    payload = {
        "tool": _TOOL,
        "kind": _KIND,
        "schema_version": history.schema_version,
        "scope": list(history.scope),
        "entries": [
            {
                "seq": e.seq,
                "recorded_at": e.recorded_at,
                "prev_hash": e.prev_hash,
                "hash": e.entry_hash,
                "facts": _fact_dicts(e.snapshot),
            }
            for e in history.entries
        ],
    }
    text = json.dumps(payload, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if len(text.encode("utf-8")) > MAX_STORE_BYTES:
        raise HistoryFullError(
            f"history would exceed {MAX_STORE_BYTES} bytes; start a new store "
            "(entries are never dropped to make room)"
        )
    return text


def require_head(history: History, expected: str) -> None:
    """Refuse a history whose head hash is not the one the operator pinned.

    This is the rollback/whole-file-rewrite check the chain cannot do alone.

    Raises:
        HistoryIntegrityError: on any difference, including a malformed pin.
    """
    if not _HEX64.fullmatch(expected) or expected != history.head:
        raise HistoryIntegrityError(
            "history head does not match the expected head: the store was rolled "
            "back, truncated or replaced since that head was recorded"
        )


# --- strict parsing -------------------------------------------------------------


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise HistoryFormatError(f"duplicate JSON key {key[:80]!r}")
        out[key] = value
    return out


def _no_constants(name: str) -> object:
    raise HistoryFormatError(f"non-finite JSON number {name!r}")


def _obj(value: object, keys: frozenset[str], what: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise HistoryFormatError(f"{what} is not a JSON object")
    if set(value) != keys:
        raise HistoryFormatError(f"{what} has unexpected or missing keys: {sorted(value)[:8]!r}")
    return value


def _string(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise HistoryFormatError(f"{what} is not a string")
    if len(value) > MAX_STRING_CHARS:
        raise HistoryFormatError(f"{what} is longer than {MAX_STRING_CHARS} characters")
    return value


def _hash(value: object, what: str) -> str:
    text = _string(value, what)
    if not _HEX64.fullmatch(text):
        raise HistoryFormatError(f"{what} is not a sha256 hex digest")
    return text


def _parse_fact(raw: object) -> PostureFact:
    item = _obj(raw, _FACT_KEYS, "a fact")
    kind_text = _string(item["kind"], "fact kind")
    try:
        kind = FactKind(kind_text)
    except ValueError as exc:
        raise HistoryFormatError(f"unknown fact kind {kind_text[:40]!r}") from exc
    detail_raw = item["detail"]
    if not isinstance(detail_raw, dict):
        raise HistoryFormatError("fact detail is not a JSON object")
    if len(detail_raw) > MAX_DETAIL_KEYS:
        raise HistoryFormatError("fact detail has too many keys")
    detail = tuple(
        sorted(
            (_string(name, "detail key"), _string(value, "detail value"))
            for name, value in detail_raw.items()
        )
    )
    return PostureFact(
        kind=kind,
        key=_string(item["key"], "fact key"),
        summary=_string(item["summary"], "fact summary"),
        detail=detail,
    )


def _parse_entry(raw: object, index: int, prev_hash: str, prev_time: str) -> HistoryEntry:
    what = f"entry {index + 1}"
    item = _obj(raw, _ENTRY_KEYS, what)
    seq = item["seq"]
    # ``bool`` is an ``int`` in Python; ``true`` must not pass for ``1``.
    if isinstance(seq, bool) or not isinstance(seq, int) or seq != index + 1:
        raise HistoryIntegrityError(
            f"{what}: sequence number is {seq!r} (entries were removed or reordered)"
        )
    recorded_at = _string(item["recorded_at"], f"{what} recorded_at")
    _check_timestamp(recorded_at)
    if recorded_at < prev_time:
        raise HistoryIntegrityError(f"{what}: dated before the entry preceding it")
    facts_raw = item["facts"]
    if not isinstance(facts_raw, list):
        raise HistoryFormatError(f"{what}: facts is not a JSON array")
    if len(facts_raw) > MAX_FACTS_PER_ENTRY:
        raise HistoryFormatError(f"{what}: more than {MAX_FACTS_PER_ENTRY} facts")
    snapshot = Snapshot(
        schema_version=DRIFT_SCHEMA_VERSION, facts=tuple(_parse_fact(f) for f in facts_raw)
    )
    _check_snapshot(snapshot)
    stored_prev = _hash(item["prev_hash"], f"{what} prev_hash")
    stored_hash = _hash(item["hash"], f"{what} hash")
    if stored_prev != prev_hash:
        raise HistoryIntegrityError(
            f"{what}: does not chain to the entry before it (the store was edited, "
            "reordered or truncated)"
        )
    if stored_hash != entry_hash(seq, recorded_at, prev_hash, snapshot):
        raise HistoryIntegrityError(
            f"{what}: content does not match its hash (the store was edited)"
        )
    return HistoryEntry(
        seq=seq,
        recorded_at=recorded_at,
        snapshot=snapshot,
        prev_hash=stored_prev,
        entry_hash=stored_hash,
    )


def parse_history(text: str) -> History:
    """Parse and fully verify a history store. All or nothing.

    Raises:
        HistoryFormatError: not JSON, not a history, an unsupported schema
            version, or any shape/bound violation.
        HistoryIntegrityError: a broken chain or an entry that fails its hash.
        HistoryScopeError: the header names an invalid scope.
    """
    if len(text.encode("utf-8", errors="replace")) > MAX_STORE_BYTES:
        raise HistoryFormatError(f"history is larger than {MAX_STORE_BYTES} bytes")
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constants)
    except (json.JSONDecodeError, ValueError) as exc:
        raise HistoryFormatError(
            f"history is not valid JSON (corrupt or truncated): {exc}"
        ) from exc
    except RecursionError as exc:
        raise HistoryFormatError("history JSON is nested too deeply") from exc

    if not isinstance(data, dict):
        raise HistoryFormatError("history is not a JSON object")
    # Version first: a future schema may legitimately carry other keys, and
    # "unsupported version" is the accurate refusal for it.
    version = data.get("schema_version")
    if data.get("tool") != _TOOL or data.get("kind") != _KIND:
        raise HistoryFormatError("file is not an mcpscan posture history")
    if version != HISTORY_SCHEMA_VERSION:
        raise HistoryFormatError(
            f"unsupported history schema_version {version!r} "
            f"(this build reads {HISTORY_SCHEMA_VERSION!r})"
        )
    top = _obj(data, _TOP_KEYS, "history")
    scope_raw = top["scope"]
    if not isinstance(scope_raw, list) or not all(isinstance(s, str) for s in scope_raw):
        raise HistoryFormatError("history scope is not a list of strings")
    scope = normalize_scope(scope_raw)
    if list(scope) != scope_raw:
        raise HistoryFormatError("history scope is not in canonical order")
    entries_raw = top["entries"]
    if not isinstance(entries_raw, list):
        raise HistoryFormatError("history entries is not a JSON array")
    if len(entries_raw) > MAX_ENTRIES:
        raise HistoryFormatError(f"history holds more than {MAX_ENTRIES} entries")

    genesis = genesis_hash(scope)
    entries: list[HistoryEntry] = []
    prev_hash, prev_time = genesis, ""
    for index, raw in enumerate(entries_raw):
        entry = _parse_entry(raw, index, prev_hash, prev_time)
        entries.append(entry)
        prev_hash, prev_time = entry.entry_hash, entry.recorded_at
    return History(
        schema_version=HISTORY_SCHEMA_VERSION,
        scope=scope,
        genesis=genesis,
        entries=tuple(entries),
    )
