# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""The scorecard model: one row per framework item, built from a scan report.

Pure functions over the frozen domain, the atlas mapping table and the set of
inspections the operator enabled. No I/O, no clock.

What a row can and cannot say
-----------------------------
A row's status is about **checks**, never about the organisation:

- ``findings``      — a mapped check that ran reported at least one finding.
- ``no_findings``   — every mapped check ran and none reported anything.
- ``partial``       — some mapped checks ran and reported nothing; others need
  an inspection that was not enabled.
- ``not_assessed``  — no mapped check ran.
- ``no_check``      — mcpscan has no check for this item at all.

"Ran" means the inspection that hosts the check was enabled. It does not mean
the inspection found anything to look at: a host with no MCP configuration
produces ``no_findings`` rows for the configuration checks. Nor is
``no_findings`` a statement of compliance — each check covers a narrow,
documented shape of one framework item.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum

from ..atlas.model import MAPPINGS, Framework
from ..domain import Report, Severity
from .catalog import CLOSED_CATALOGS


class Activation(Enum):
    """What has to be enabled for a check to run."""

    DEFAULT = "default"
    ONLINE = "online"
    TOKEN_STORES = "inspect_token_stores"  # nosec B105 - a flag name, not a credential
    PROCESS_ENV = "inspect_process_env"
    TELEMETRY = "inspect_telemetry"
    BROKER = "inspect_broker"
    SKILL_CONTENT = "inspect_skill_content"
    SERVER_SOURCE = "inspect_server_source"
    # A tool list from any source: a live loopback server, a sandboxed stdio
    # server, or a saved ``tools/list`` file.
    TOOL_LIST = "tool_list"
    # Only a live HTTP handshake can show a server answering without credentials.
    LIVE_HTTP = "live_http"
    # A tool list captured under a server name, joined to auto-approval grants.
    NAMED_TOOL_LIST = "named_tool_list"
    # Emitted by ``mcpscan lan`` only; the localhost scan never produces it.
    LAN = "lan"


_HINTS: dict[Activation, str] = {
    Activation.DEFAULT: "default scan",
    Activation.ONLINE: "--online",
    Activation.TOKEN_STORES: "--inspect-token-stores",
    Activation.PROCESS_ENV: "--inspect-process-env",
    Activation.TELEMETRY: "--inspect-telemetry",
    Activation.BROKER: "--inspect-broker",
    Activation.SKILL_CONTENT: "--inspect-skill-content",
    Activation.SERVER_SOURCE: "--inspect-server-source",
    Activation.TOOL_LIST: "--inspect-live-tools or --tools-json",
    Activation.LIVE_HTTP: "--inspect-live-tools",
    Activation.NAMED_TOOL_LIST: "--tools-json NAME=PATH or --spawn-stdio",
    Activation.LAN: "mcpscan lan (a separate command)",
}


def activation_hint(activation: Activation) -> str:
    """The flag or command that enables ``activation``, for display."""
    return _HINTS[activation]


def _each(activation: Activation, *check_ids: str) -> dict[str, Activation]:
    return dict.fromkeys(check_ids, activation)


# Every check id the atlas maps, with what enables it. Audited against
# ``engine.scan``; ``tests/test_compliance.py`` fails if a mapped check id is
# missing here or an id here is not mapped, so a new check cannot ship without
# stating how it is switched on.
CHECK_ACTIVATION: dict[str, Activation] = {
    **_each(
        Activation.DEFAULT,
        "CONFIG-UNREADABLE",
        "CRED-GIT",
        "CRED-PERMS",
        "CRED-PLAINTEXT",
        "CRED-REUSE",
        "DATAPACK-STORE-PERMS",
        "EXPOSE-BIND",
        "LISTENER-OBSERVED",
        "PIN-UNPINNED",
        "SCOPE-AUTOAPPROVE-WILDCARD",
        "SCOPE-DANGEROUS-ALLOW",
        "SCOPE-DANGEROUS-AUTOAPPROVE",
        "SCOPE-WILDCARD",
        "TOOL-HIDDEN-UNICODE",
        "TOOL-INJECTION-TEXT",
    ),
    **_each(Activation.ONLINE, "PIN-KNOWN-VULN", "VULN-KNOWN"),
    **_each(Activation.TOKEN_STORES, "TOKEN-STORE-EXPIRED", "TOKEN-STORE-PERMS"),
    **_each(Activation.PROCESS_ENV, "CRED-ENV"),
    **_each(Activation.TELEMETRY, "TELEMETRY-ABSENT", "TELEMETRY-PERMS", "TELEMETRY-STALE"),
    **_each(
        Activation.BROKER,
        "BROKER-ABSENT",
        "BROKER-ALLOWLIST-PERMISSIVE",
        "BROKER-EVIDENCE-MISMATCH",
        "BROKER-EVIDENCE-MISSING",
        "BROKER-MANIFEST-UNVERIFIED",
        "BROKER-NO-AUDIT",
        "BROKER-PARSE-ERROR",
    ),
    **_each(
        Activation.SKILL_CONTENT,
        "HOOK-CREDENTIAL-PATH",
        "HOOK-REMOTE-EXEC",
        "SKILL-HIDDEN-UNICODE",
        "SKILL-INJECTION-TEXT",
        "SKILL-REMOTE-EXEC",
        "SKILL-TOOLS-UNRESTRICTED",
    ),
    **_each(
        Activation.SERVER_SOURCE,
        "SRC-CODE-EVAL",
        "SRC-PATH-UNCONFINED",
        "SRC-SHELL-EXEC",
        "SRC-SSRF-FETCH",
    ),
    **_each(
        Activation.TOOL_LIST,
        "LIVE-TOOL-CROSS-TOOL-DIRECTIVE",
        "LIVE-TOOL-DUPLICATE-NAME",
        "LIVE-TOOL-HIDDEN-UNICODE",
        "LIVE-TOOL-INJECTION-TEXT",
        "LIVE-TOOL-OVERSIZED-DESCRIPTION",
        "LIVE-TOOL-SHADOW",
        "LIVE-TOOLS-INCOMPLETE",
        "LIVE-TOOLS-UNAVAILABLE",
    ),
    **_each(Activation.LIVE_HTTP, "LIVE-TOOLS-UNAUTHENTICATED"),
    **_each(
        Activation.NAMED_TOOL_LIST,
        "LP-AUTOAPPROVE-DESTRUCTIVE",
        "LP-AUTOAPPROVE-WRITE",
        "LP-GRANT-UNUSED",
    ),
    **_each(Activation.LAN, "LAN-EXPOSED"),
}


def scope_from_flags(
    *,
    online: bool = False,
    inspect_token_stores: bool = False,
    inspect_process_env: bool = False,
    inspect_telemetry: bool = False,
    inspect_broker: bool = False,
    inspect_skill_content: bool = False,
    inspect_server_source: bool = False,
    inspect_live_tools: bool = False,
    tools_json: bool = False,
    spawn_stdio: bool = False,
) -> frozenset[Activation]:
    """The inspections a scan with these flags runs. ``LAN`` is never included."""
    enabled = {
        Activation.DEFAULT: True,
        Activation.ONLINE: online,
        Activation.TOKEN_STORES: inspect_token_stores,
        Activation.PROCESS_ENV: inspect_process_env,
        Activation.TELEMETRY: inspect_telemetry,
        Activation.BROKER: inspect_broker,
        Activation.SKILL_CONTENT: inspect_skill_content,
        Activation.SERVER_SOURCE: inspect_server_source,
        Activation.TOOL_LIST: inspect_live_tools or tools_json,
        Activation.LIVE_HTTP: inspect_live_tools,
        # --spawn-stdio is refused by the CLI without --inspect-live-tools.
        Activation.NAMED_TOOL_LIST: tools_json or (inspect_live_tools and spawn_stdio),
    }
    return frozenset(a for a, on in enabled.items() if on)


class Status(Enum):
    """What the mapped checks established for one framework item."""

    FINDINGS = "findings"
    NO_FINDINGS = "no_findings"
    PARTIAL = "partial"
    NOT_ASSESSED = "not_assessed"
    NO_CHECK = "no_check"


# Most serious first; used to name the worst severity on a row.
_SEVERITY_ORDER = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


@dataclass(frozen=True)
class ControlRow:
    """One framework item and what this run's checks established for it."""

    framework: Framework
    ref: str
    title: str
    status: Status
    checks: tuple[str, ...]  # every check id mapped to this item, sorted
    checks_not_run: tuple[str, ...]  # the subset whose inspection was not enabled
    finding_count: int = 0
    accepted_count: int = 0  # findings carrying an unexpired acceptance
    worst_severity: Severity | None = None
    finding_ids: tuple[str, ...] = ()  # distinct check ids that fired, sorted

    @property
    def needs(self) -> tuple[str, ...]:
        """Distinct, sorted hints for the inspections ``checks_not_run`` need."""
        return tuple(sorted({activation_hint(CHECK_ACTIVATION[c]) for c in self.checks_not_run}))


@dataclass(frozen=True)
class FrameworkCard:
    """All rows for one framework."""

    framework: Framework
    # True when the framework publishes a fixed list and every item is shown,
    # including those no check maps to. False for ATT&CK and ATLAS.
    closed: bool
    rows: tuple[ControlRow, ...]

    def count(self, status: Status) -> int:
        return sum(1 for r in self.rows if r.status is status)


@dataclass(frozen=True)
class Scorecard:
    """The scorecard for one scan."""

    frameworks: tuple[FrameworkCard, ...]
    scope: frozenset[Activation]
    # Sources the scan could not fully inspect; their checks may have missed
    # findings, so "no findings" rows are weaker when this is non-zero.
    incomplete_sources: int
    # Findings whose check id the atlas does not map; they appear on no row.
    unmapped_findings: int


def _items_by_framework() -> dict[Framework, dict[str, tuple[str, list[str]]]]:
    """framework -> ref -> (title, [check ids mapped to it])."""
    items: dict[Framework, dict[str, tuple[str, list[str]]]] = {f: {} for f in Framework}
    for check_id in sorted(MAPPINGS):
        for ref in MAPPINGS[check_id]:
            _title, checks = items[ref.framework].setdefault(ref.ref, (ref.title, []))
            if check_id not in checks:
                checks.append(check_id)
    return items


def _row(
    framework: Framework,
    ref: str,
    title: str,
    checks: list[str],
    scope: frozenset[Activation],
    fired: dict[str, list[tuple[Severity, bool]]],
) -> ControlRow:
    if not checks:
        return ControlRow(framework, ref, title, Status.NO_CHECK, (), ())
    not_run = tuple(c for c in checks if CHECK_ACTIVATION[c] not in scope)
    hits = [(c, sev, accepted) for c in checks for sev, accepted in fired.get(c, ())]
    if hits:
        status = Status.FINDINGS
    elif len(not_run) == len(checks):
        status = Status.NOT_ASSESSED
    elif not_run:
        status = Status.PARTIAL
    else:
        status = Status.NO_FINDINGS
    severities = {sev for _c, sev, _a in hits}
    worst = next((s for s in _SEVERITY_ORDER if s in severities), None)
    return ControlRow(
        framework=framework,
        ref=ref,
        title=title,
        status=status,
        checks=tuple(checks),
        checks_not_run=not_run,
        finding_count=len(hits),
        accepted_count=sum(1 for _c, _s, accepted in hits if accepted),
        worst_severity=worst,
        finding_ids=tuple(sorted({c for c, _s, _a in hits})),
    )


def build_scorecard(
    report: Report,
    scope: frozenset[Activation],
    frameworks: Iterable[Framework] | None = None,
) -> Scorecard:
    """Roll ``report``'s findings up per framework item.

    Args:
        report: The scan result, with any acceptance ledger already applied.
        scope: The inspections that produced it (:func:`scope_from_flags`).
        frameworks: Restrict the card to these frameworks; default is all, in
            the atlas's own order.
    """
    wanted = tuple(Framework) if frameworks is None else tuple(dict.fromkeys(frameworks))
    fired: dict[str, list[tuple[Severity, bool]]] = {}
    unmapped = 0
    for server in report.servers:
        for finding in server.findings:
            if finding.id not in MAPPINGS:
                unmapped += 1
                continue
            accepted = finding.acceptance is not None and not finding.acceptance.expired
            fired.setdefault(finding.id, []).append((finding.severity, accepted))

    items = _items_by_framework()
    cards: list[FrameworkCard] = []
    for framework in wanted:
        cited = items[framework]
        catalog = CLOSED_CATALOGS.get(framework)
        if catalog is not None:
            order = [(ref, title) for ref, title in catalog]
        else:
            order = [(ref, cited[ref][0]) for ref in sorted(cited)]
        rows = tuple(
            _row(framework, ref, title, cited.get(ref, (title, []))[1], scope, fired)
            for ref, title in order
        )
        cards.append(FrameworkCard(framework, catalog is not None, rows))

    return Scorecard(
        frameworks=tuple(cards),
        scope=scope,
        incomplete_sources=sum(1 for s in report.servers if s.inspection_incomplete),
        unmapped_findings=unmapped,
    )
