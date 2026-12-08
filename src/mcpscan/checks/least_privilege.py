# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Least-privilege analysis: auto-approval grants vs. what a server declares.

``checks.tool_scope`` judges a grant by its *text* (a wildcard, a shell-like
name). This module judges it by *evidence*: it joins the auto-approval grants in
host configs to a tool list the operator captured for that server (a saved
``--tools-json NAME=PATH`` manifest or a sandboxed ``--spawn-stdio NAME=...``
capture) and reports only what both sides state directly:

- ``LP-AUTOAPPROVE-DESTRUCTIVE`` — a grant covers a tool the server itself
  annotates ``destructiveHint: true``;
- ``LP-AUTOAPPROVE-WRITE`` — a grant covers a tool the server annotates as not
  read-only (``readOnlyHint: false``) without calling it destructive;
- ``LP-GRANT-UNUSED`` — a grant names one specific tool the server does not
  advertise, in a manifest known to be complete.

What is deliberately **not** claimed: a tool without annotations is reported as
*undeclared*, never as safe or unsafe; whether a server "needs" a credential or
a tool cannot be proven from configuration and is not asserted. Annotations are
the server's own untrusted claims — a destructive claim is an admission worth
acting on, while a read-only claim is not proof of safety (see the rationale
text). Advise only: nothing here edits a config.

Pure: no I/O. Every loop is bounded by the caps below and by the manifest caps
enforced at capture time (``discovery.live_tools``).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum

from ..adapters.base import ParsedConfig
from ..discovery.live_tools import LiveManifest, LiveTool
from ..domain import Dimension, Finding, Location, Severity
from .live_tools import display_name
from .tool_scope import is_dangerous_tool

# Grants analysed per server, and the longest grant text considered. Beyond
# either, the analysis is marked ``truncated`` rather than silently partial.
MAX_GRANTS_PER_SERVER = 256
MAX_GRANT_CHARS = 512
# Tool names quoted in one finding title.
_NAMES_SHOWN = 5

_MCP_PREFIX = "mcp__"
_NOT_NAME_CHAR = re.compile(r"[^A-Za-z0-9_-]")

SOURCE_AUTO_APPROVE = "autoApprove"
SOURCE_ALLOW = "permissions.allow"


class ToolEffect(Enum):
    """What a tool's own annotations say it does."""

    DESTRUCTIVE = "destructive"
    WRITE = "write"
    READ_ONLY = "read_only"
    UNDECLARED = "undeclared"


def declared_effect(annotations: object) -> ToolEffect:
    """Classify a tool from its MCP behaviour hints. Only real booleans count.

    An explicit ``destructiveHint: true`` wins even beside ``readOnlyHint:
    true``: the pair is contradictory, and the admission is the safer reading.
    Absent hints are ``UNDECLARED`` — the MCP defaults are not applied, because a
    finding must rest on what the server stated, not on a default.
    """
    if not isinstance(annotations, dict):
        return ToolEffect.UNDECLARED
    read_only = annotations.get("readOnlyHint")
    destructive = annotations.get("destructiveHint")
    if destructive is True:
        return ToolEffect.DESTRUCTIVE
    if read_only is True:
        return ToolEffect.READ_ONLY
    if read_only is False or destructive is False:
        return ToolEffect.WRITE
    return ToolEffect.UNDECLARED


def normalize_server_name(name: str) -> str:
    """A server name as it appears inside an ``mcp__<server>__<tool>`` grant."""
    return _NOT_NAME_CHAR.sub("_", name)


def glob_match(pattern: str, text: str) -> bool:
    """Match ``text`` against ``pattern`` where ``*`` matches any run of characters.

    Linear-time and regex-free on purpose: the pattern comes from a config file
    and a backtracking engine would let ``*a*a*a…`` stall the scan.
    """
    parts = pattern.split("*")
    if len(parts) == 1:
        return pattern == text
    first, last = parts[0], parts[-1]
    end = len(text) - len(last)
    if end < len(first) or not text.startswith(first) or not text.endswith(last):
        return False
    position = len(first)
    for middle in parts[1:-1]:
        index = text.find(middle, position, end)
        if index < 0:
            return False
        position = index + len(middle)
    return True


@dataclass(frozen=True)
class GrantVerdict:
    """One auto-approval grant, measured against the server's advertised tools."""

    entry: str
    source: str  # SOURCE_AUTO_APPROVE or SOURCE_ALLOW
    location: str  # the config file holding the grant
    broad: bool  # a wildcard or a whole-server grant
    covered: int  # advertised tools the grant auto-approves
    destructive: tuple[str, ...] = ()
    write: tuple[str, ...] = ()
    read_only: int = 0
    undeclared: int = 0
    unused: bool = False  # names one tool the complete manifest does not hold


@dataclass(frozen=True)
class ServerGrantAnalysis:
    """Least-privilege result for one named server.

    ``analysed`` is False when the manifest could not be used at all (``error``
    says why): no conclusion — including "clean" — may be drawn from it.
    ``complete`` is False when the manifest is known to be partial, in which
    case unused-grant findings are withheld.
    """

    server_name: str
    manifest_url: str
    analysed: bool
    complete: bool = False
    truncated: bool = False
    advertised: int = 0
    auto_approved: int = 0
    grants: tuple[GrantVerdict, ...] = field(default_factory=tuple)
    findings: tuple[Finding, ...] = field(default_factory=tuple)
    error: str = ""


def _candidate_grants(name: str, configs: Sequence[ParsedConfig]) -> list[tuple[str, str, str]]:
    """Every ``(entry, source, config path)`` that can apply to server ``name``."""
    wanted = normalize_server_name(name)
    grants: list[tuple[str, str, str]] = []
    for config in configs:
        for server in config.servers:
            if normalize_server_name(server.name) == wanted:
                grants += [
                    (entry, SOURCE_AUTO_APPROVE, config.path) for entry in server.auto_approve
                ]
        grants += [
            (entry, SOURCE_ALLOW, config.path)
            for entry in config.allow_permissions
            if entry.startswith(_MCP_PREFIX)
        ]
    return grants


def _covers(entry: str, source: str, server: str, tool: str) -> bool:
    """Whether ``entry`` auto-approves ``tool`` on the (normalized) ``server``."""
    qualified = f"{_MCP_PREFIX}{server}__{tool}"
    if entry.startswith(_MCP_PREFIX):
        return entry == f"{_MCP_PREFIX}{server}" or glob_match(entry, qualified)
    # A bare name is a per-server autoApprove entry, already scoped to the server.
    return source == SOURCE_AUTO_APPROVE and glob_match(entry, tool)


def _targets_server(entry: str, source: str, server: str) -> bool:
    """Whether a grant that covers no advertised tool was still aimed at ``server``."""
    if not entry.startswith(_MCP_PREFIX):
        return source == SOURCE_AUTO_APPROVE
    rest = entry[len(_MCP_PREFIX) :]
    return rest == server or rest.startswith(f"{server}__")


def _is_broad(entry: str, server: str) -> bool:
    return "*" in entry or entry == f"{_MCP_PREFIX}{server}"


def _quote(names: Sequence[str]) -> str:
    shown = ", ".join(display_name(n) for n in names[:_NAMES_SHOWN])
    extra = len(names) - _NAMES_SHOWN
    return f"{shown} (+{extra} more)" if extra > 0 else shown


def _effect_finding(
    verdict: GrantVerdict, server: str, names: Sequence[str], *, destructive: bool
) -> Finding:
    claim = "destructive" if destructive else "state-changing (not read-only)"
    title = (
        f"{verdict.source} grant {display_name(verdict.entry)} auto-approves "
        f"{len(names)} tool(s) that server {display_name(server)} declares {claim}: "
        f"{_quote(names)}"
    )
    location = Location(path=verdict.location)
    remediation = "Remove these tools from auto-approval so each call is confirmed" + (
        ", replacing the broad grant with the specific tools that need no confirmation."
        if verdict.broad
        else "."
    )
    hint = "destructiveHint=true" if destructive else "readOnlyHint=false"
    rationale = (
        f"The server's own tool list marks these tools {hint}; auto-approval removes "
        "the human check before the call. Annotations are the server's claim: a tool "
        "it does not mark this way is not thereby safe."
    )
    if destructive:
        return Finding(
            id="LP-AUTOAPPROVE-DESTRUCTIVE",
            dimension=Dimension.TOOL_SCOPE,
            severity=Severity.HIGH,
            title=title,
            location=location,
            remediation=remediation,
            rationale=rationale,
        )
    return Finding(
        id="LP-AUTOAPPROVE-WRITE",
        dimension=Dimension.TOOL_SCOPE,
        severity=Severity.MEDIUM,
        title=title,
        location=location,
        remediation=remediation,
        rationale=rationale,
    )


def _unused_finding(verdict: GrantVerdict, server: str) -> Finding:
    return Finding(
        id="LP-GRANT-UNUSED",
        dimension=Dimension.TOOL_SCOPE,
        severity=Severity.LOW,
        title=(
            f"{verdict.source} grant {display_name(verdict.entry)} names a tool that "
            f"server {display_name(server)} does not advertise"
        ),
        location=Location(path=verdict.location),
        remediation="Remove the unused grant.",
        rationale=(
            "A standing approval for a tool that does not exist grants nothing "
            "today and pre-approves any tool that later appears under that name."
        ),
    )


def _findings_for(verdict: GrantVerdict, server: str) -> list[Finding]:
    if verdict.unused:
        return [_unused_finding(verdict, server)]
    # A shell/exec-class grant is already a HIGH ``SCOPE-DANGEROUS-*`` finding;
    # reporting its effect again would bill the same grant twice.
    if is_dangerous_tool(verdict.entry):
        return []
    findings: list[Finding] = []
    if verdict.destructive:
        findings.append(_effect_finding(verdict, server, verdict.destructive, destructive=True))
    if verdict.write:
        findings.append(_effect_finding(verdict, server, verdict.write, destructive=False))
    return findings


def analyze_server_grants(
    name: str, manifest: LiveManifest, configs: Sequence[ParsedConfig]
) -> ServerGrantAnalysis:
    """Measure every grant that applies to server ``name`` against ``manifest``."""
    if not manifest.ok:
        return ServerGrantAnalysis(
            server_name=name,
            manifest_url=manifest.url,
            analysed=False,
            error=manifest.error or "manifest unavailable",
        )
    server = normalize_server_name(name)
    complete = not manifest.truncated and manifest.malformed_entries == 0
    effects: dict[str, ToolEffect] = {}
    for tool in manifest.tools:
        effect = _tool_effect(tool)
        # A name advertised twice keeps its most severe declared effect.
        known = effects.get(tool.name)
        if known is None or _EFFECT_RANK[effect] < _EFFECT_RANK[known]:
            effects[tool.name] = effect

    candidates = sorted(set(_candidate_grants(name, configs)))
    truncated = len(candidates) > MAX_GRANTS_PER_SERVER
    verdicts: list[GrantVerdict] = []
    approved: set[str] = set()
    for entry, source, path in candidates[:MAX_GRANTS_PER_SERVER]:
        if len(entry) > MAX_GRANT_CHARS:
            truncated = True
            continue
        covered = sorted(t for t in effects if _covers(entry, source, server, t))
        broad = _is_broad(entry, server)
        if not covered and (broad or not _targets_server(entry, source, server)):
            # Aimed at another server, or a broad grant with nothing to cover.
            continue
        approved.update(covered)
        by_effect = {effect: [t for t in covered if effects[t] is effect] for effect in ToolEffect}
        verdicts.append(
            GrantVerdict(
                entry=entry,
                source=source,
                location=path,
                broad=broad,
                covered=len(covered),
                destructive=tuple(by_effect[ToolEffect.DESTRUCTIVE]),
                write=tuple(by_effect[ToolEffect.WRITE]),
                read_only=len(by_effect[ToolEffect.READ_ONLY]),
                undeclared=len(by_effect[ToolEffect.UNDECLARED]),
                unused=not covered and complete,
            )
        )

    findings = [f for verdict in verdicts for f in _findings_for(verdict, name)]
    return ServerGrantAnalysis(
        server_name=name,
        manifest_url=manifest.url,
        analysed=True,
        complete=complete,
        truncated=truncated,
        advertised=len(effects),
        auto_approved=len(approved),
        grants=tuple(verdicts),
        findings=tuple(findings),
    )


_EFFECT_RANK: dict[ToolEffect, int] = {
    ToolEffect.DESTRUCTIVE: 0,
    ToolEffect.WRITE: 1,
    ToolEffect.UNDECLARED: 2,
    ToolEffect.READ_ONLY: 3,
}


def _tool_effect(tool: LiveTool) -> ToolEffect:
    return declared_effect(tool.annotations)


def analyze_least_privilege(
    configs: Sequence[ParsedConfig], manifests: Sequence[tuple[str, LiveManifest]]
) -> tuple[ServerGrantAnalysis, ...]:
    """One analysis per ``(server name, manifest)``, in the order given."""
    return tuple(analyze_server_grants(name, manifest, configs) for name, manifest in manifests)
