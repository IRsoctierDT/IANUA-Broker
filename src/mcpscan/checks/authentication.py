# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Authentication check: does a live MCP server answer an anonymous client?

The opt-in live capture (:mod:`mcpscan.discovery.live_tools`) never sends an
``Authorization`` header or a cookie. So when that capture completes the MCP
handshake and receives a ``tools/list`` result over loopback HTTP, the server
has demonstrably served its tool list to a client that presented no identity.
That is the whole evidence this check relies on; it sends nothing itself.

What it does **not** establish, and says so in the finding:

- whether ``tools/call`` is also unauthenticated — mcpscan never invokes a tool;
- whether the server validates the ``Origin`` header (DNS-rebinding defence).

A server that refuses the anonymous handshake (HTTP 401/403, or any other
failure) produces no finding here; it is reported by ``LIVE-TOOLS-UNAVAILABLE``
as a surface that was not inspected.

Scope: loopback HTTP captures only. A sandboxed stdio server has no network
listener to authenticate, and a saved ``tools/list`` file says nothing about
how it was obtained. Pure: no I/O, no clock, no network.
"""

from __future__ import annotations

from ..discovery.live_tools import LiveManifest
from ..domain import Dimension, Finding, Location, Severity

_HTTP_SCHEME = "http://"

_NOT_TESTED = (
    "Not tested: whether tool calls also succeed without credentials (mcpscan "
    "never invokes a tool) and whether the server validates the Origin header."
)


def check_unauthenticated_listing(
    manifest: LiveManifest, *, beyond_loopback: bool = False
) -> list[Finding]:
    """Flag a loopback HTTP MCP server that listed its tools to an anonymous client.

    Args:
        manifest: The live capture. Only a successful (``ok``) capture whose
            ``url`` is ``http://…`` is evidence; anything else yields no finding.
        beyond_loopback: True when socket enumeration observed the same port
            listening on a non-loopback address, so the unauthenticated surface
            is not confined to this machine.

    Returns:
        Zero or one ``LIVE-TOOLS-UNAUTHENTICATED`` finding: HIGH when the port
        is also bound beyond loopback, LOW otherwise.
    """
    if not manifest.ok or not manifest.url.startswith(_HTTP_SCHEME):
        return []

    if beyond_loopback:
        severity = Severity.HIGH
        title = "MCP server lists its tools without authentication and is bound beyond loopback"
        reach = (
            "The same port is also listening on a non-loopback address, so other "
            "hosts that can route to it may reach the same unauthenticated surface; "
            "actual reachability still depends on routing and firewall policy."
        )
        remediation = (
            "Bind the server to loopback, or require authentication on every request "
            "(the MCP authorization flow, or an authenticating reverse proxy) before "
            "exposing it to a network."
        )
    else:
        severity = Severity.LOW
        title = "MCP server lists its tools without authentication (loopback)"
        reach = (
            "No non-loopback listener was observed on this port, so the surface is "
            "confined to this machine: any local process can reach it, and so can a "
            "web page if the server does not validate the Origin header."
        )
        remediation = (
            "Require authentication on every request where the server supports it, "
            "and confirm it validates the Origin header. Keep it bound to loopback."
        )

    return [
        Finding(
            id="LIVE-TOOLS-UNAUTHENTICATED",
            dimension=Dimension.EXPOSURE,
            severity=severity,
            title=title,
            location=Location(path=manifest.url),
            remediation=remediation,
            rationale=(
                "mcpscan completed the MCP handshake and received a tools/list result "
                "without sending an Authorization header or a cookie, so the server "
                f"answers clients that present no identity. {reach} {_NOT_TESTED}"
            ),
        )
    ]


__all__ = ["check_unauthenticated_listing"]
