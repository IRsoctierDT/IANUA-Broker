# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Opt-in posture history (ADR-19): chain integrity, strict parsing, bounds, CLI.

The store is hostile input until verified, so most of this file is refusals:
every tampering, truncation, shape and bound violation must become a typed
:class:`HistoryError` (CLI exit 2) — never a partial view, a repair, or a reset.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest

from mcpscan import engine as engine_mod
from mcpscan.cli import main
from mcpscan.discovery.sockets import EnumerationResult
from mcpscan.drift.model import (
    DRIFT_SCHEMA_VERSION,
    Direction,
    DriftCause,
    FactKind,
    PostureFact,
    Snapshot,
)
from mcpscan.history import (
    MAX_ENTRIES,
    MAX_FACTS_PER_ENTRY,
    HistoryError,
    HistoryFormatError,
    HistoryFullError,
    HistoryIntegrityError,
    HistoryScopeError,
    HistorySelectionError,
    append_snapshot,
    build_timeline,
    drift_between,
    empty_history,
    parse_history,
    render_history,
    require_head,
    select_entry,
)
from mcpscan.history import store as store_mod
from mcpscan.history.io import HistoryAccessError, load_history, record_snapshot
from mcpscan.history.render import (
    render_json_history_drift,
    render_json_timeline,
    render_terminal_history_drift,
    render_terminal_timeline,
)
from mcpscan.inventory import collect as inventory_collect
from mcpscan.report.writer import ReplaceInProgressError, replace_private

_SCOPE = ("posture", "inventory")
_T1 = "2026-12-01T08:00:00+00:00"
_T2 = "2026-12-02T08:00:00+00:00"
_T3 = "2026-12-03T08:00:00+00:00"


def _fact(kind: FactKind, key: str, summary: str = "s", /, **detail: str) -> PostureFact:
    return PostureFact(kind=kind, key=key, summary=summary, detail=tuple(sorted(detail.items())))


def _snap(*facts: PostureFact) -> Snapshot:
    ordered = sorted(facts, key=lambda f: (f.kind.value, f.key))
    return Snapshot(schema_version=DRIFT_SCHEMA_VERSION, facts=tuple(ordered))


_ASSET = _fact(
    FactKind.ASSET, "asset:mcp_server:/p/.mcp.json:db", "npx db (mcp_server)", kind="mcp_server"
)
_SERVER = _fact(FactKind.SERVER, "server:/p/.mcp.json#db", "/p/.mcp.json#db", exposure="local")
_FINDING = _fact(
    FactKind.FINDING,
    "finding:/p/.mcp.json#db:SCOPE-AUTOAPPROVE-WILDCARD:/p/.mcp.json:",
    "SCOPE-AUTOAPPROVE-WILDCARD — wildcard",
    id="SCOPE-AUTOAPPROVE-WILDCARD",
    severity="medium",
    dimension="tool_scope",
)


def _three() -> str:
    """A rendered three-entry store: clean, then a finding appears, then the asset goes."""
    history = empty_history(_SCOPE)
    history = append_snapshot(history, _snap(_ASSET, _SERVER), recorded_at=_T1)
    history = append_snapshot(history, _snap(_ASSET, _SERVER, _FINDING), recorded_at=_T2)
    history = append_snapshot(history, _snap(_SERVER, _FINDING), recorded_at=_T3)
    return render_history(history)


def _edit(text: str, mutate: Callable[[dict[str, object]], None]) -> str:
    data = json.loads(text)
    mutate(data)
    return json.dumps(data)


def _entries(data: dict[str, object]) -> list[dict[str, object]]:
    entries = data["entries"]
    assert isinstance(entries, list)
    return entries


# --- round trip and determinism -----------------------------------------------


def test_round_trip_is_byte_stable_and_verifies() -> None:
    text = _three()
    history = parse_history(text)
    assert [e.seq for e in history.entries] == [1, 2, 3]
    assert history.scope == _SCOPE
    assert history.head == history.entries[-1].entry_hash
    assert render_history(history) == text  # same history, same bytes


def test_empty_history_round_trips_and_head_is_genesis() -> None:
    empty = empty_history(("inventory", "posture"))  # canonicalized
    assert empty.scope == _SCOPE and empty.head == empty.genesis
    assert parse_history(render_history(empty)) == empty


def test_append_does_not_mutate_and_chains_to_previous() -> None:
    first = append_snapshot(empty_history(_SCOPE), _snap(_ASSET), recorded_at=_T1)
    second = append_snapshot(first, _snap(_ASSET), recorded_at=_T1)  # same instant is allowed
    assert len(first.entries) == 1 and len(second.entries) == 2
    assert second.entries[1].prev_hash == first.head
    assert second.entries[0].prev_hash == first.genesis


def test_scope_is_bound_into_the_chain() -> None:
    # Re-labelling the header's scope must break verification, not relabel history.
    tampered = _edit(_three(), lambda d: d.__setitem__("scope", ["posture"]))
    with pytest.raises(HistoryIntegrityError, match="does not chain"):
        parse_history(tampered)


def test_summary_is_covered_by_the_entry_hash() -> None:
    # The baseline digest ignores summaries; the history chain must not.
    def mutate(data: dict[str, object]) -> None:
        facts = _entries(data)[0]["facts"]
        assert isinstance(facts, list)
        facts[0]["summary"] = "relabelled"

    with pytest.raises(HistoryIntegrityError, match="does not match its hash"):
        parse_history(_edit(_three(), mutate))


# --- tampering and truncation fail closed --------------------------------------


def test_edited_fact_detail_is_refused() -> None:
    def mutate(data: dict[str, object]) -> None:
        facts = _entries(data)[1]["facts"]
        assert isinstance(facts, list)
        facts[-1]["detail"]["exposure"] = "exposed"

    with pytest.raises(HistoryIntegrityError):
        parse_history(_edit(_three(), mutate))


def test_removed_middle_entry_is_refused() -> None:
    with pytest.raises(HistoryIntegrityError, match="removed or reordered"):
        parse_history(_edit(_three(), lambda d: _entries(d).pop(1)))


def test_removed_first_entry_is_refused() -> None:
    with pytest.raises(HistoryIntegrityError):
        parse_history(_edit(_three(), lambda d: _entries(d).pop(0)))


def test_reordered_entries_are_refused() -> None:
    with pytest.raises(HistoryIntegrityError):
        parse_history(_edit(_three(), lambda d: _entries(d).reverse()))


def test_renumbered_entry_with_recomputed_seq_still_breaks_the_chain() -> None:
    def mutate(data: dict[str, object]) -> None:
        entries = _entries(data)
        entries.pop(1)
        entries[1]["seq"] = 2  # hide the gap; prev_hash still names the removed entry

    with pytest.raises(HistoryIntegrityError, match="does not chain"):
        parse_history(_edit(_three(), mutate))


def test_backdated_entry_is_refused() -> None:
    def mutate(data: dict[str, object]) -> None:
        _entries(data)[2]["recorded_at"] = "2026-11-01T00:00:00+00:00"

    with pytest.raises(HistoryIntegrityError, match="dated before"):
        parse_history(_edit(_three(), mutate))


@pytest.mark.parametrize("keep", [0.25, 0.5, 0.9])
def test_file_cut_off_mid_way_is_refused(keep: float) -> None:
    text = _three()
    with pytest.raises(HistoryFormatError, match="corrupt or truncated"):
        parse_history(text[: int(len(text) * keep)])


def test_dropped_tail_is_caught_only_by_the_expected_head() -> None:
    # The honest limit of an unkeyed chain: cleanly removing the newest entries
    # leaves a valid shorter chain. The operator-pinned head is what catches it.
    full = parse_history(_three())
    rolled_back = parse_history(_edit(_three(), lambda d: _entries(d).pop()))
    assert len(rolled_back.entries) == 2
    require_head(full, full.head)
    with pytest.raises(HistoryIntegrityError, match="rolled back"):
        require_head(rolled_back, full.head)


@pytest.mark.parametrize("pin", ["", "abc", "Z" * 64, "0" * 64])
def test_require_head_refuses_malformed_or_wrong_pins(pin: str) -> None:
    with pytest.raises(HistoryIntegrityError):
        require_head(parse_history(_three()), pin)


# --- strict shape: reject, never repair ----------------------------------------


def _set_first_fact(field: str, value: object) -> Callable[[dict[str, object]], None]:
    def mutate(data: dict[str, object]) -> None:
        facts = _entries(data)[0]["facts"]
        assert isinstance(facts, list)
        facts[0][field] = value

    return mutate


_SHAPE_CASES: list[tuple[str, Callable[[dict[str, object]], None], str]] = [
    ("extra top-level key", lambda d: d.__setitem__("note", "x"), "unexpected or missing keys"),
    ("missing entries", lambda d: d.pop("entries"), "unexpected or missing keys"),
    ("wrong tool", lambda d: d.__setitem__("tool", "other"), "not an mcpscan posture history"),
    ("wrong kind", lambda d: d.__setitem__("kind", "baseline"), "not an mcpscan posture history"),
    ("future schema", lambda d: d.__setitem__("schema_version", "2.0"), "unsupported history"),
    ("numeric schema", lambda d: d.__setitem__("schema_version", 1.0), "unsupported history"),
    ("scope not a list", lambda d: d.__setitem__("scope", "posture"), "list of strings"),
    ("scope of numbers", lambda d: d.__setitem__("scope", [1]), "list of strings"),
    ("scope out of order", lambda d: d.__setitem__("scope", ["inventory", "posture"]), "canonical"),
    ("entries not a list", lambda d: d.__setitem__("entries", {}), "not a JSON array"),
    ("entry not an object", lambda d: _entries(d).__setitem__(0, []), "not a JSON object"),
    ("entry extra key", lambda d: _entries(d)[0].__setitem__("x", 1), "unexpected or missing"),
    ("seq as string", lambda d: _entries(d)[0].__setitem__("seq", "1"), "sequence number"),
    ("seq as bool", lambda d: _entries(d)[0].__setitem__("seq", True), "sequence number"),
    ("timestamp not string", lambda d: _entries(d)[0].__setitem__("recorded_at", 5), "string"),
    (
        "timestamp with offset",
        lambda d: _entries(d)[0].__setitem__("recorded_at", "2026-12-01T08:00:00+02:00"),
        "not UTC ISO-8601",
    ),
    (
        "impossible date",
        lambda d: _entries(d)[0].__setitem__("recorded_at", "2026-13-45T08:00:00+00:00"),
        "not a real date",
    ),
    ("facts not a list", lambda d: _entries(d)[0].__setitem__("facts", {}), "not a JSON array"),
    ("prev_hash not hex", lambda d: _entries(d)[0].__setitem__("prev_hash", "x"), "sha256"),
    ("hash uppercase", lambda d: _entries(d)[0].__setitem__("hash", "A" * 64), "sha256"),
    ("hash not string", lambda d: _entries(d)[0].__setitem__("hash", 7), "not a string"),
    ("fact unknown kind", _set_first_fact("kind", "secret"), "unknown fact kind"),
    ("fact kind not string", _set_first_fact("kind", 3), "not a string"),
    ("fact key not string", _set_first_fact("key", 3), "not a string"),
    ("fact key empty", _set_first_fact("key", ""), "empty key"),
    ("fact summary too long", _set_first_fact("summary", "x" * 5000), "longer than"),
    ("fact detail not object", _set_first_fact("detail", []), "detail is not a JSON object"),
    ("fact detail value not string", _set_first_fact("detail", {"a": 1}), "not a string"),
    (
        "fact detail too many keys",
        _set_first_fact("detail", {str(i): "v" for i in range(65)}),
        "too many keys",
    ),
    ("fact extra key", _set_first_fact("raw", "x"), "unexpected or missing"),
]


@pytest.mark.parametrize(
    ("mutate", "message"),
    [(m, msg) for _id, m, msg in _SHAPE_CASES],
    ids=[case_id for case_id, _m, _msg in _SHAPE_CASES],
)
def test_invalid_shape_is_rejected(
    mutate: Callable[[dict[str, object]], None], message: str
) -> None:
    with pytest.raises(HistoryError, match=message):
        parse_history(_edit(_three(), mutate))


def test_unknown_scope_token_is_a_scope_error() -> None:
    with pytest.raises(HistoryScopeError):
        parse_history(_edit(_three(), lambda d: d.__setitem__("scope", ["posture", "secrets"])))


@pytest.mark.parametrize("scope", [(), ("inventory",), ("posture", "posture"), ("posture", "x")])
def test_empty_history_rejects_invalid_scope(scope: tuple[str, ...]) -> None:
    with pytest.raises(HistoryScopeError):
        empty_history(scope)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "not valid JSON"),
        ("not json", "not valid JSON"),
        ("[]", "not a JSON object"),
        ('"history"', "not a JSON object"),
        ('{"tool": "ianua-broker", "tool": "ianua-broker"}', "duplicate JSON key"),
        ('{"tool": NaN}', "non-finite"),
        ("[" * 100_000, "nested too deeply|not valid JSON"),
    ],
    ids=["empty", "garbage", "array", "string", "duplicate-key", "nan", "deep-nesting"],
)
def test_non_history_input_is_rejected(text: str, message: str) -> None:
    with pytest.raises(HistoryFormatError, match=message):
        parse_history(text)


def test_non_canonical_fact_order_is_rejected() -> None:
    def mutate(data: dict[str, object]) -> None:
        facts = _entries(data)[0]["facts"]
        assert isinstance(facts, list)
        facts.reverse()

    with pytest.raises(HistoryFormatError, match="canonical order"):
        parse_history(_edit(_three(), mutate))


def test_duplicate_fact_key_is_rejected() -> None:
    def mutate(data: dict[str, object]) -> None:
        facts = _entries(data)[0]["facts"]
        assert isinstance(facts, list)
        facts.append(dict(facts[-1]))

    with pytest.raises(HistoryFormatError, match="repeat a key"):
        parse_history(_edit(_three(), mutate))


# --- bounds --------------------------------------------------------------------


def test_oversized_store_text_is_rejected_before_parsing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = _three()
    monkeypatch.setattr(store_mod, "MAX_STORE_BYTES", 64)
    with pytest.raises(HistoryFormatError, match="larger than"):
        parse_history(text)


def test_render_refuses_to_exceed_the_byte_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    history = parse_history(_three())
    monkeypatch.setattr(store_mod, "MAX_STORE_BYTES", 64)
    with pytest.raises(HistoryFullError, match="never dropped"):
        render_history(history)


def test_full_store_refuses_another_entry_and_drops_nothing() -> None:
    history = empty_history(("posture",))
    for _ in range(MAX_ENTRIES):
        history = append_snapshot(history, _snap(), recorded_at=_T1)
    with pytest.raises(HistoryFullError, match="start a new store"):
        append_snapshot(history, _snap(), recorded_at=_T1)
    assert len(history.entries) == MAX_ENTRIES


def test_too_many_entries_on_disk_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _three()
    monkeypatch.setattr(store_mod, "MAX_ENTRIES", 2)
    with pytest.raises(HistoryFormatError, match="more than 2 entries"):
        parse_history(text)


def test_snapshot_over_the_fact_cap_is_refused() -> None:
    facts = [_fact(FactKind.ASSET, f"asset:{i:06d}") for i in range(MAX_FACTS_PER_ENTRY + 1)]
    with pytest.raises(HistoryFullError, match="cap"):
        append_snapshot(empty_history(_SCOPE), _snap(*facts), recorded_at=_T1)


def test_too_many_facts_on_disk_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _three()
    monkeypatch.setattr(store_mod, "MAX_FACTS_PER_ENTRY", 1)
    with pytest.raises(HistoryFormatError, match="more than 1 facts"):
        parse_history(text)


@pytest.mark.parametrize(
    "bad",
    [
        _fact(FactKind.ASSET, ""),
        _fact(FactKind.ASSET, "k", "x" * 5000),
        _fact(FactKind.ASSET, "k", **{f"d{i}": "v" for i in range(65)}),
    ],
    ids=["empty-key", "long-summary", "many-detail-keys"],
)
def test_append_refuses_unstorable_facts(bad: PostureFact) -> None:
    with pytest.raises(HistoryFormatError):
        append_snapshot(empty_history(_SCOPE), _snap(bad), recorded_at=_T1)


def test_append_refuses_foreign_snapshot_schema() -> None:
    with pytest.raises(HistoryFormatError, match="unsupported snapshot"):
        append_snapshot(empty_history(_SCOPE), Snapshot(schema_version="9"), recorded_at=_T1)


@pytest.mark.parametrize("when", ["2026-12-01", "2026-12-01T08:00:00Z", "yesterday", ""])
def test_append_refuses_non_canonical_timestamps(when: str) -> None:
    with pytest.raises(HistoryFormatError):
        append_snapshot(empty_history(_SCOPE), _snap(), recorded_at=when)


def test_append_refuses_a_clock_that_went_backwards() -> None:
    history = append_snapshot(empty_history(_SCOPE), _snap(), recorded_at=_T2)
    with pytest.raises(HistoryIntegrityError, match="clock went backwards"):
        append_snapshot(history, _snap(), recorded_at=_T1)


# --- timeline and drift --------------------------------------------------------


def test_timeline_tracks_first_and_last_seen() -> None:
    timeline = build_timeline(parse_history(_three()))
    lives = {life.key: life for life in timeline.lifecycles}

    asset = lives[_ASSET.key]
    assert (asset.first_seq, asset.last_seq, asset.seen_count, asset.present) == (1, 2, 2, False)
    assert (asset.first_seen, asset.last_seen) == (_T1, _T2)

    server = lives[_SERVER.key]
    assert (server.first_seq, server.last_seq, server.present) == (1, 3, True)

    finding = lives[_FINDING.key]
    assert (finding.first_seq, finding.first_seen, finding.present) == (2, _T2, True)


def test_timeline_steps_count_regressions_against_the_previous_entry() -> None:
    steps = build_timeline(parse_history(_three())).steps
    assert [(s.seq, s.changes, s.regressions, s.improvements) for s in steps] == [
        (1, 0, 0, 0),
        (2, 1, 1, 0),  # the finding appeared
        (3, 1, 0, 0),  # an asset left: informational
    ]


def test_timeline_counts_detail_changes() -> None:
    history = append_snapshot(empty_history(_SCOPE), _snap(_SERVER), recorded_at=_T1)
    exposed = _fact(FactKind.SERVER, _SERVER.key, _SERVER.summary, exposure="exposed")
    history = append_snapshot(history, _snap(exposed), recorded_at=_T2)
    history = append_snapshot(history, _snap(exposed), recorded_at=_T3)
    life = build_timeline(history).lifecycles[0]
    assert life.change_count == 1 and life.seen_count == 3


def test_timeline_of_empty_history() -> None:
    timeline = build_timeline(empty_history(_SCOPE))
    assert timeline.steps == () and timeline.lifecycles == ()
    assert "No snapshots recorded" in render_terminal_timeline(timeline)


def test_drift_between_reuses_the_diff_semantics() -> None:
    history = parse_history(_three())
    report = drift_between(history, 1, 3)
    by_key = {e.key: e for e in report.entries}
    # A newly firing check is how a disappeared control shows up: a regression.
    assert by_key[_FINDING.key].direction is Direction.REGRESSION
    assert by_key[_FINDING.key].cause is DriftCause.CONFIG_DRIFT
    assert by_key[_ASSET.key].cause is DriftCause.INVENTORY_DRIFT
    assert drift_between(history, 2, 3).regressions == ()


def test_lost_visibility_is_a_regression_between_recorded_points() -> None:
    seen = _fact(FactKind.SERVER, "server:live", "live", inspection_incomplete="false")
    dark = _fact(FactKind.SERVER, "server:live", "live", inspection_incomplete="true")
    history = append_snapshot(empty_history(_SCOPE), _snap(seen), recorded_at=_T1)
    history = append_snapshot(history, _snap(dark), recorded_at=_T2)
    (entry,) = drift_between(history, 1, 2).entries
    assert entry.cause is DriftCause.INSPECTION_REGRESSION
    assert entry.direction is Direction.REGRESSION


@pytest.mark.parametrize(("older", "newer"), [(2, 2), (3, 1), (0, 2), (1, 9)])
def test_drift_between_rejects_bad_ranges(older: int, newer: int) -> None:
    with pytest.raises(HistorySelectionError):
        drift_between(parse_history(_three()), older, newer)


def test_select_entry_bounds() -> None:
    history = parse_history(_three())
    assert select_entry(history, 3).seq == 3
    with pytest.raises(HistorySelectionError, match="no entry #4"):
        select_entry(history, 4)


# --- rendering -----------------------------------------------------------------


def test_terminal_timeline_lists_sections_and_states() -> None:
    out = render_terminal_timeline(build_timeline(parse_history(_three())))
    assert "history: 3 snapshot(s), scope posture+inventory" in out
    assert "Assets (0 present, 1 gone)" in out
    assert "Findings (1 present, 0 gone)" in out
    assert "#2  2026-12-02T08:00:00+00:00  3 fact(s)  1 change(s): 1 regression(s)" in out


def test_terminal_timeline_defangs_recorded_strings() -> None:
    hostile = _fact(FactKind.ASSET, "asset:x", "evil\x1b[2J\nforged line")
    history = append_snapshot(empty_history(_SCOPE), _snap(hostile), recorded_at=_T1)
    out = render_terminal_timeline(build_timeline(history))
    assert "\x1b" not in out and "\nforged line" not in out


def test_json_timeline_is_stable_and_complete() -> None:
    timeline = build_timeline(parse_history(_three()))
    first, second = render_json_timeline(timeline), render_json_timeline(timeline)
    assert first == second
    payload = json.loads(first)
    assert payload["head"] == timeline.head
    assert [s["seq"] for s in payload["snapshots"]] == [1, 2, 3]
    assert {life["key"] for life in payload["lifecycles"]} == {
        _ASSET.key,
        _SERVER.key,
        _FINDING.key,
    }


def test_history_drift_renderers_name_both_points() -> None:
    history = parse_history(_three())
    older, newer = select_entry(history, 1), select_entry(history, 2)
    report = drift_between(history, 1, 2)
    assert "history drift: #1 (2026-12-01T08:00:00+00:00) -> #2" in render_terminal_history_drift(
        older, newer, report
    )
    payload = json.loads(render_json_history_drift(older, newer, report))
    assert payload["from"]["hash"] == older.entry_hash
    assert payload["to"]["seq"] == 2
    assert payload["drift"]["summary"]["regressions"] == 1


# --- the file edge -------------------------------------------------------------


def test_record_creates_private_store_then_appends(tmp_path: Path) -> None:
    store = tmp_path / "history.json"
    first = record_snapshot(store, _snap(_ASSET), scope=_SCOPE, recorded_at=_T1)
    assert first.created and first.previous is None and first.entry.seq == 1
    if os.name == "posix":
        assert store.stat().st_mode & 0o777 == 0o600
    second = record_snapshot(
        store,
        _snap(_ASSET, _FINDING),
        scope=_SCOPE,
        recorded_at=_T2,
        expect_head=first.history.head,
    )
    assert not second.created and second.previous == first.entry and second.entry.seq == 2
    assert load_history(store, expect_head=second.history.head) == second.history
    assert not list(tmp_path.glob(".*mcpscan-tmp"))  # no lock file left behind


def test_record_refuses_a_tampered_store_and_leaves_it_untouched(tmp_path: Path) -> None:
    store = tmp_path / "history.json"
    store.write_text(_edit(_three(), lambda d: _entries(d).pop(1)), encoding="utf-8")
    before = store.read_bytes()
    with pytest.raises(HistoryIntegrityError):
        record_snapshot(store, _snap(), scope=_SCOPE, recorded_at=_T3)
    assert store.read_bytes() == before  # never extended, never reset
    assert not list(tmp_path.glob(".*mcpscan-tmp"))


def test_record_refuses_a_corrupt_store_instead_of_resetting_it(tmp_path: Path) -> None:
    store = tmp_path / "history.json"
    store.write_text("{not json", encoding="utf-8")
    with pytest.raises(HistoryFormatError):
        record_snapshot(store, _snap(), scope=_SCOPE, recorded_at=_T1)
    assert store.read_text(encoding="utf-8") == "{not json"


def test_record_refuses_an_empty_file_instead_of_treating_it_as_new(tmp_path: Path) -> None:
    store = tmp_path / "history.json"
    store.write_text("", encoding="utf-8")
    with pytest.raises(HistoryFormatError):
        record_snapshot(store, _snap(), scope=_SCOPE, recorded_at=_T1)


def test_record_refuses_a_scope_change(tmp_path: Path) -> None:
    store = tmp_path / "history.json"
    record_snapshot(store, _snap(), scope=_SCOPE, recorded_at=_T1)
    with pytest.raises(HistoryScopeError, match="separate store"):
        record_snapshot(store, _snap(), scope=("posture",), recorded_at=_T2)


def test_record_with_expected_head_refuses_a_deleted_store(tmp_path: Path) -> None:
    with pytest.raises(HistoryAccessError, match="removed"):
        record_snapshot(
            tmp_path / "gone.json", _snap(), scope=_SCOPE, recorded_at=_T1, expect_head="0" * 64
        )
    assert not (tmp_path / "gone.json").exists()


def test_record_with_wrong_expected_head_writes_nothing(tmp_path: Path) -> None:
    store = tmp_path / "history.json"
    record_snapshot(store, _snap(), scope=_SCOPE, recorded_at=_T1)
    before = store.read_bytes()
    with pytest.raises(HistoryIntegrityError):
        record_snapshot(store, _snap(), scope=_SCOPE, recorded_at=_T2, expect_head="f" * 64)
    assert store.read_bytes() == before


def test_record_refuses_when_a_writer_lock_exists(tmp_path: Path) -> None:
    store = tmp_path / "history.json"
    lock = tmp_path / ".history.json.mcpscan-tmp"
    lock.write_text("", encoding="utf-8")
    with pytest.raises(HistoryAccessError, match="another mcpscan"):
        record_snapshot(store, _snap(), scope=_SCOPE, recorded_at=_T1)
    assert lock.exists() and not store.exists()  # a live writer's lock is never removed


def test_record_into_missing_directory_is_an_access_error(tmp_path: Path) -> None:
    with pytest.raises(HistoryAccessError, match="cannot write"):
        record_snapshot(tmp_path / "nope" / "h.json", _snap(), scope=_SCOPE, recorded_at=_T1)


def test_load_missing_store_is_an_access_error(tmp_path: Path) -> None:
    with pytest.raises(HistoryAccessError, match="cannot read"):
        load_history(tmp_path / "absent.json")


def test_load_refuses_a_directory(tmp_path: Path) -> None:
    with pytest.raises(HistoryAccessError):
        load_history(tmp_path)


def test_load_refuses_an_oversized_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from mcpscan.history import io as io_mod

    store = tmp_path / "history.json"
    store.write_text(_three(), encoding="utf-8")
    monkeypatch.setattr(io_mod, "MAX_STORE_BYTES", 16)
    with pytest.raises(HistoryAccessError, match="cap 16"):
        load_history(store)


def test_invalid_utf8_in_the_store_fails_verification(tmp_path: Path) -> None:
    # The bounded reader replaces undecodable bytes; the chain must then refuse
    # the store rather than accept the substituted text.
    store = tmp_path / "history.json"
    raw = _three().encode("utf-8").replace(b"npx db (mcp_server)", b"npx \xff\xfe (mcp_server)", 1)
    store.write_bytes(raw)
    with pytest.raises(HistoryIntegrityError, match="does not match its hash"):
        load_history(store)


@pytest.mark.skipif(os.name != "posix", reason="symlink creation needs privileges on Windows")
def test_symlinked_store_is_refused_for_read_and_write(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "real.json"
    target.write_text(_three(), encoding="utf-8")
    link = tmp_path / "history.json"
    link.symlink_to(target)
    with pytest.raises(HistoryAccessError, match="symbolic link"):
        load_history(link)
    with pytest.raises(HistoryAccessError, match="symbolic link"):
        record_snapshot(link, _snap(), scope=_SCOPE, recorded_at=_T3)
    assert target.read_text(encoding="utf-8") == _three()


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs POSIX permissions and a non-root user"
)
def test_unreadable_store_is_an_access_error(tmp_path: Path) -> None:
    store = tmp_path / "history.json"
    store.write_text(_three(), encoding="utf-8")
    store.chmod(0o000)
    try:
        with pytest.raises(HistoryAccessError, match="cannot read"):
            load_history(store)
    finally:
        store.chmod(0o600)


def test_permission_denied_reading_is_an_access_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Root-proof variant of the test above: the OS refusal itself is simulated.
    store = tmp_path / "history.json"
    store.write_text(_three(), encoding="utf-8")

    def deny(self: Path, *args: object, **kwargs: object) -> str:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_text", deny)
    with pytest.raises(HistoryAccessError, match="Permission denied"):
        load_history(store)


def test_permission_denied_writing_is_an_access_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def deny(*args: object, **kwargs: object) -> int:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(os, "open", deny)
    with pytest.raises(HistoryAccessError, match="cannot write"):
        record_snapshot(tmp_path / "h.json", _snap(), scope=_SCOPE, recorded_at=_T1)


# --- replace_private (the atomic writer) ---------------------------------------


def test_replace_private_writes_atomically_with_owner_only_mode(tmp_path: Path) -> None:
    target = tmp_path / "file.json"
    target.write_text("old", encoding="utf-8")
    assert replace_private(target, lambda: "new") == "new"
    assert target.read_text(encoding="utf-8") == "new"
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["file.json"]


def test_replace_private_build_failure_keeps_the_old_file(tmp_path: Path) -> None:
    target = tmp_path / "file.json"
    target.write_text("old", encoding="utf-8")

    def boom() -> str:
        raise RuntimeError("no")

    with pytest.raises(RuntimeError):
        replace_private(target, boom)
    assert target.read_text(encoding="utf-8") == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["file.json"]


def test_replace_private_build_sees_the_file_under_the_lock(tmp_path: Path) -> None:
    target = tmp_path / "file.json"
    target.write_text("1", encoding="utf-8")

    def build() -> str:
        # A second writer arriving now is refused: no lost update.
        with pytest.raises(ReplaceInProgressError):
            replace_private(target, lambda: "intruder")
        return target.read_text(encoding="utf-8") + "2"

    replace_private(target, build)
    assert target.read_text(encoding="utf-8") == "12"


@pytest.mark.skipif(os.name != "posix", reason="symlink creation needs privileges on Windows")
def test_replace_private_refuses_a_planted_symlink_at_the_temp_name(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("keep", encoding="utf-8")
    (tmp_path / ".file.json.mcpscan-tmp").symlink_to(victim)
    with pytest.raises(ReplaceInProgressError):
        replace_private(tmp_path / "file.json", lambda: "x")
    assert victim.read_text(encoding="utf-8") == "keep"


# --- CLI -----------------------------------------------------------------------


@pytest.fixture
def quiet_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """No listening sockets, so two recordings of one project are comparable."""
    empty = EnumerationResult(sockets=())
    monkeypatch.setattr(engine_mod, "enumerate_listening", lambda: empty)
    monkeypatch.setattr(inventory_collect, "enumerate_listening", lambda: empty)


def _project(tmp_path: Path, auto_approve: list[str]) -> Path:
    root = tmp_path / "proj"
    root.mkdir(exist_ok=True)
    (root / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "db": {"command": "npx", "args": ["db@1.0.0"], "autoApprove": auto_approve}
                }
            }
        ),
        encoding="utf-8",
    )
    return root


def _head(out: str) -> str:
    return next(line for line in out.splitlines() if line.startswith("head: ")).split()[1]


@pytest.mark.usefixtures("quiet_host")
def test_cli_record_then_timeline_then_drift(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = tmp_path / "history.json"
    root = _project(tmp_path, [])
    assert main(["history", "--record", str(store), "--root", str(root), "--no-probe"]) == 0
    first = capsys.readouterr()
    assert "recorded snapshot #1" in first.err and "created" in first.err
    head1 = _head(first.out)

    _project(tmp_path, ["*"])  # a wildcard auto-approval appears
    args = ["history", "--record", str(store), "--root", str(root), "--no-probe"]
    assert main([*args, "--expect-head", head1, "--fail-on-regression"]) == 1
    second = capsys.readouterr()
    assert "recorded snapshot #2" in second.err
    assert "history drift: #1" in second.out and "SCOPE-AUTOAPPROVE-WILDCARD" in second.out

    assert main(["history", "--store", str(store)]) == 0
    timeline = capsys.readouterr().out
    assert "history: 2 snapshot(s)" in timeline and "Assets (2 present, 0 gone)" in timeline

    drift_json = tmp_path / "drift.json"
    assert main(["history", "--store", str(store), "--from", "1", "--json", str(drift_json)]) == 0
    assert json.loads(drift_json.read_text(encoding="utf-8"))["to"]["seq"] == 2
    capsys.readouterr()
    assert main(["history", "--store", str(store), "--to", "2", "--fail-on-regression"]) == 1

    timeline_json = tmp_path / "timeline.json"
    assert main(["history", "--store", str(store), "--json", str(timeline_json)]) == 0
    assert len(json.loads(timeline_json.read_text(encoding="utf-8"))["snapshots"]) == 2


@pytest.mark.usefixtures("quiet_host")
def test_cli_record_writes_drift_json_and_is_clean_when_nothing_changed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store, root = tmp_path / "h.json", _project(tmp_path, [])
    base = ["history", "--record", str(store), "--root", str(root), "--no-inventory"]
    assert main(base) == 0
    out = tmp_path / "d.json"
    assert main([*base, "--json", str(out), "--fail-on-regression"]) == 0
    assert "No drift from baseline" in capsys.readouterr().out
    assert json.loads(out.read_text(encoding="utf-8"))["drift"]["summary"]["total"] == 0


@pytest.mark.usefixtures("quiet_host")
def test_cli_verify_and_expected_head(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store, root = tmp_path / "h.json", _project(tmp_path, [])
    assert main(["history", "--record", str(store), "--root", str(root), "--no-inventory"]) == 0
    head = _head(capsys.readouterr().out)
    assert main(["history", "--store", str(store), "--verify", "--expect-head", head]) == 0
    assert f"head: {head}" in capsys.readouterr().out
    assert main(["history", "--store", str(store), "--verify", "--expect-head", "0" * 64]) == 2
    assert "rolled" in capsys.readouterr().err


@pytest.mark.usefixtures("quiet_host")
def test_cli_tampered_store_exits_2_with_no_partial_view(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = tmp_path / "h.json"
    store.write_text(_edit(_three(), lambda d: _entries(d).pop(1)), encoding="utf-8")
    for extra in ([], ["--verify"], ["--from", "1", "--to", "2"]):
        assert main(["history", "--store", str(store), *extra]) == 2
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err.startswith("error: ")
    before = store.read_bytes()
    root = _project(tmp_path, [])
    assert main(["history", "--record", str(store), "--root", str(root), "--no-probe"]) == 2
    assert store.read_bytes() == before


@pytest.mark.usefixtures("quiet_host")
def test_cli_scope_follows_the_collection_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store, root = tmp_path / "h.json", _project(tmp_path, [])
    manifest = tmp_path / "tools.json"
    manifest.write_text(json.dumps({"tools": []}), encoding="utf-8")
    args = ["history", "--record", str(store), "--root", str(root), "--no-inventory"]
    assert main([*args, "--tools-json", f"db={manifest}"]) == 0
    assert parse_history(store.read_text(encoding="utf-8")).scope == ("posture", "live_tools")
    capsys.readouterr()
    assert main(args) == 2  # same store, different surfaces
    assert "separate store" in capsys.readouterr().err


def test_cli_missing_store_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["history", "--store", str(tmp_path / "absent.json")]) == 2
    assert "cannot read history" in capsys.readouterr().err


def test_cli_bad_range_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store = tmp_path / "h.json"
    store.write_text(_three(), encoding="utf-8")
    assert main(["history", "--store", str(store), "--from", "3", "--to", "1"]) == 2
    assert "older and a newer" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["history"],
        ["history", "--record", "a", "--store", "b"],
        ["history", "--record", "a", "--verify"],
        ["history", "--record", "a", "--from", "1"],
        ["history", "--store", "a", "--verify", "--to", "2"],
        ["scan", "--record", "a"],
        ["diff", "--store", "a"],
        ["inventory", "--expect-head", "0"],
        ["trust", "--verify"],
        ["baseline", "--from", "1"],
    ],
)
def test_cli_rejects_contradictory_or_misplaced_history_options(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert excinfo.value.code == 2


def test_default_scan_writes_no_history(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # ADR-19: state exists only at a path the operator names. A plain scan in an
    # empty directory must leave it empty.
    monkeypatch.setattr(engine_mod, "enumerate_listening", lambda: EnumerationResult(sockets=()))
    monkeypatch.chdir(tmp_path)
    main(["scan", "--root", str(tmp_path)])
    assert list(tmp_path.iterdir()) == []
