# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Collect trust profiles across every discovered host config (Tier 4 wiring).

Walks the same config surfaces as ``engine.scan`` — user-level and project host
configs via the adapter seam — parses each, and trust-profiles its servers.
Read-only and offline; no network, no writes.

With ``tools_json`` (saved ``tools/list`` documents the operator names), each
manifest is joined to the auto-approval grants for that server name and the
result is attached as least-privilege evidence. Reading a file opens no
connection and runs no server code.
"""

from __future__ import annotations

import os
import platform
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..adapters.base import ParsedConfig
from ..checks.least_privilege import analyze_least_privilege
from ..discovery.live_tools import load_tools_json
from ..domain import SecretFingerprint
from ..engine import _adapters
from ..io_safe import SafeReadError, safe_read_text
from .analyze import (
    analyze_config,
    apply_shared_credentials,
    build_trust_report,
    config_credential_fingerprints,
)
from .model import TrustProfile, TrustReport


def _read(path: Path) -> str | None:
    try:
        return safe_read_text(path, root=path.parent)
    except SafeReadError:
        return None


def collect_trust(
    *,
    roots: Sequence[Path] | None = None,
    system: str | None = None,
    env: Mapping[str, str] | None = None,
    tools_json: Sequence[tuple[str, Path]] = (),
) -> TrustReport:
    """Discover host configs and produce a trust report over their MCP servers.

    Args:
        roots: Project roots to scan for host configs (defaults to cwd).
        system: ``platform.system()`` override (for testing).
        env: Environment mapping override (for testing).
        tools_json: ``(server name, path)`` saved tool lists to measure the
            auto-approval grants against. A file that cannot be read or parsed
            yields an analysis with ``analysed=False`` — reported, never skipped.
    """
    system = system or platform.system()
    env = env if env is not None else os.environ
    roots = list(roots) if roots is not None else [Path.cwd()]

    profiles: list[TrustProfile] = []
    configs: list[ParsedConfig] = []
    fingerprints: dict[str, tuple[SecretFingerprint, ...]] = {}
    for adapter in _adapters():
        candidates = [Path(str(c)) for c in adapter.default_config_paths(system, env)]
        for root in roots:
            candidates.extend(adapter.project_config_paths(root))
        for path in candidates:
            if not path.exists() or not path.is_file():
                continue
            raw = _read(path)
            if raw is None:
                continue
            parsed = adapter.parse(str(path), raw)
            profiles.extend(analyze_config(parsed, adapter.name))
            configs.append(parsed)
            fingerprints.update(config_credential_fingerprints(parsed))

    # Cross-subject blast radius: one credential on >= 2 subjects becomes a
    # SHARED-CREDENTIAL relationship on each (relationship only — no score change).
    manifests = [(name, load_tools_json(path)) for name, path in sorted(set(tools_json))]
    return build_trust_report(
        apply_shared_credentials(profiles, fingerprints),
        analyze_least_privilege(configs, manifests),
    )
