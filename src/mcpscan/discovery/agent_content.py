# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Locate agent content on disk: skills, agents, commands, plugins, hooks.

The I/O half of R-SKILL-CONTENT (the checks in ``checks.skill_content`` are
pure). Given project roots and the user's ``.claude`` directory, it lists the
files an agent host would load as instructions or run as hooks:

- ``<dir>/.claude/skills/*/SKILL.md``, ``agents/**/*.md``, ``commands/**/*.md``;
- ``<dir>/.claude/settings.json`` and ``settings.local.json`` (their ``hooks``);
- any plugin root (a directory holding ``.claude-plugin/plugin.json``): its
  manifest, ``hooks/hooks.json``, ``skills/``, ``agents/`` and ``commands/``.

It only lists. Reading goes through ``io_safe`` in the engine, so a symlink
that leaves its base directory, an oversized file or a planted FIFO is refused
there and reported. Directory symlinks are never followed, and the walk stops
at fixed directory and file caps; hitting a cap is returned as ``truncated`` so
the scan can say the surface was only partly inspected.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

MAX_CONTENT_FILES = 2000
_MAX_DIRS = 5000
# How deep below a root (or below ~/.claude/plugins) a plugin root may sit.
_PLUGIN_SEARCH_DEPTH = 6
_PROJECT_PLUGIN_DEPTH = 2
_MARKDOWN_DEPTH = 3

SKILL = "skill"
AGENT = "agent"
COMMAND = "command"
HOOKS_SETTINGS = "hooks-settings"
HOOKS_PLUGIN = "hooks-plugin"
PLUGIN_MANIFEST = "plugin-manifest"


@dataclass(frozen=True)
class ContentFile:
    """One file to inspect, with the directory its real path must stay inside."""

    path: Path
    kind: str
    base: Path


class _Budget:
    """Shared directory/file caps for one discovery run."""

    def __init__(self) -> None:
        self.dirs = 0
        self.truncated = False

    def enter_dir(self) -> bool:
        self.dirs += 1
        if self.dirs > _MAX_DIRS:
            self.truncated = True
            return False
        return True


def _subdirs(path: Path, budget: _Budget) -> list[Path]:
    """Real (non-symlink) child directories of ``path``, sorted; [] on error."""
    if not budget.enter_dir():
        return []
    try:
        with os.scandir(path) as entries:
            return sorted(Path(e.path) for e in entries if e.is_dir(follow_symlinks=False))
    except OSError:
        return []


def _files(path: Path, suffix: str, budget: _Budget) -> list[Path]:
    """Child entries of ``path`` that are not directories and end in ``suffix``."""
    if not budget.enter_dir():
        return []
    try:
        with os.scandir(path) as entries:
            return sorted(
                Path(e.path)
                for e in entries
                if e.name.lower().endswith(suffix) and not e.is_dir(follow_symlinks=False)
            )
    except OSError:
        return []


def _markdown_tree(path: Path, depth: int, budget: _Budget) -> Iterator[Path]:
    if not _is_real_dir(path):
        return
    yield from _files(path, ".md", budget)
    if depth > 1:
        for child in _subdirs(path, budget):
            yield from _markdown_tree(child, depth - 1, budget)


def _is_real_dir(path: Path) -> bool:
    try:
        return path.is_dir() and not path.is_symlink()
    except OSError:
        return False


def _present(path: Path) -> bool:
    """True when something is at ``path`` (including a dangling symlink)."""
    try:
        return path.is_symlink() or path.exists()
    except OSError:
        return False


def _content_dirs(owner: Path, base: Path, budget: _Budget) -> Iterator[ContentFile]:
    """Skills, agents and commands under ``owner`` (a ``.claude`` dir or plugin root)."""
    skills = owner / "skills"
    if _is_real_dir(skills):
        for skill_dir in _subdirs(skills, budget):
            candidate = skill_dir / "SKILL.md"
            if _present(candidate):
                yield ContentFile(candidate, SKILL, base)
    for md in _markdown_tree(owner / "agents", 2, budget):
        yield ContentFile(md, AGENT, base)
    for md in _markdown_tree(owner / "commands", _MARKDOWN_DEPTH, budget):
        yield ContentFile(md, COMMAND, base)


def _claude_dir(claude: Path, budget: _Budget) -> Iterator[ContentFile]:
    if not _is_real_dir(claude):
        return
    yield from _content_dirs(claude, claude, budget)
    for name in ("settings.json", "settings.local.json"):
        candidate = claude / name
        if _present(candidate):
            yield ContentFile(candidate, HOOKS_SETTINGS, claude)


def _plugin_roots(start: Path, depth: int, budget: _Budget) -> Iterator[Path]:
    """Directories at or below ``start`` that hold ``.claude-plugin/plugin.json``."""
    if not _is_real_dir(start):
        return
    if _present(start / ".claude-plugin" / "plugin.json"):
        yield start
    if depth <= 0:
        return
    for child in _subdirs(start, budget):
        if child.name in (".git", "node_modules", ".venv", "__pycache__"):
            continue
        yield from _plugin_roots(child, depth - 1, budget)


def _plugin(root: Path, budget: _Budget) -> Iterator[ContentFile]:
    yield ContentFile(root / ".claude-plugin" / "plugin.json", PLUGIN_MANIFEST, root)
    hooks = root / "hooks" / "hooks.json"
    if _present(hooks):
        yield ContentFile(hooks, HOOKS_PLUGIN, root)
    yield from _content_dirs(root, root, budget)


def discover_agent_content(
    roots: Sequence[Path], user_claude_dir: Path | None
) -> tuple[tuple[ContentFile, ...], bool]:
    """List agent-content files under ``roots`` and the user's ``.claude`` dir.

    Returns ``(files, truncated)``. ``files`` is de-duplicated and in a stable
    order; ``truncated`` is True when a directory or file cap stopped the walk.
    """
    budget = _Budget()
    found: list[ContentFile] = []
    seen: set[Path] = set()

    def _take(items: Iterator[ContentFile]) -> None:
        for item in items:
            if item.path in seen:
                continue
            if len(found) >= MAX_CONTENT_FILES:
                budget.truncated = True
                return
            seen.add(item.path)
            found.append(item)

    for root in roots:
        _take(_claude_dir(root / ".claude", budget))
        for plugin_root in _plugin_roots(root, _PROJECT_PLUGIN_DEPTH, budget):
            _take(_plugin(plugin_root, budget))
    if user_claude_dir is not None:
        _take(_claude_dir(user_claude_dir, budget))
        for plugin_root in _plugin_roots(user_claude_dir / "plugins", _PLUGIN_SEARCH_DEPTH, budget):
            _take(_plugin(plugin_root, budget))
    return tuple(found), budget.truncated
