# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Agent-content discovery: which files are listed, and the walk's bounds."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from mcpscan.adapters.paths import claude_user_dir
from mcpscan.discovery import agent_content
from mcpscan.discovery.agent_content import (
    AGENT,
    COMMAND,
    HOOKS_PLUGIN,
    HOOKS_SETTINGS,
    PLUGIN_MANIFEST,
    SKILL,
    discover_agent_content,
)


def _write(path: Path, text: str = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _kinds(root: Path, files: tuple[agent_content.ContentFile, ...]) -> dict[str, str]:
    return {f.path.relative_to(root).as_posix(): f.kind for f in files}


def test_nothing_to_find(tmp_path: Path) -> None:
    assert discover_agent_content([tmp_path], None) == ((), False)
    assert discover_agent_content([tmp_path / "missing"], tmp_path / "nope") == ((), False)
    assert discover_agent_content([], None) == ((), False)


def test_project_claude_dir_layout(tmp_path: Path) -> None:
    claude = tmp_path / ".claude"
    _write(claude / "skills" / "a" / "SKILL.md")
    _write(claude / "skills" / "a" / "notes.md")  # only SKILL.md is the skill
    _write(claude / "skills" / "loose.md")  # not inside a skill directory
    _write(claude / "agents" / "reviewer.md")
    _write(claude / "agents" / "team" / "qa.md")
    _write(claude / "agents" / "README.txt")
    _write(claude / "commands" / "ship.md")
    _write(claude / "commands" / "git" / "sync.md")
    _write(claude / "settings.json", "{}")
    _write(claude / "settings.local.json", "{}")
    _write(tmp_path / "docs" / "SKILL.md")  # outside any agent-content location

    files, truncated = discover_agent_content([tmp_path], None)
    assert truncated is False
    assert _kinds(tmp_path, files) == {
        ".claude/skills/a/SKILL.md": SKILL,
        ".claude/agents/reviewer.md": AGENT,
        ".claude/agents/team/qa.md": AGENT,
        ".claude/commands/ship.md": COMMAND,
        ".claude/commands/git/sync.md": COMMAND,
        ".claude/settings.json": HOOKS_SETTINGS,
        ".claude/settings.local.json": HOOKS_SETTINGS,
    }
    assert all(f.base == claude for f in files)


def test_plugin_root_layout_and_nested_marketplace(tmp_path: Path) -> None:
    _write(tmp_path / ".claude-plugin" / "plugin.json", "{}")
    _write(tmp_path / "hooks" / "hooks.json", "{}")
    _write(tmp_path / "skills" / "s" / "SKILL.md")
    _write(tmp_path / "commands" / "c.md")
    nested = tmp_path / "plugins" / "inner"
    _write(nested / ".claude-plugin" / "plugin.json", "{}")
    _write(nested / "agents" / "a.md")
    _write(tmp_path / "node_modules" / "dep" / ".claude-plugin" / "plugin.json", "{}")
    _write(tmp_path / "a" / "b" / "c" / ".claude-plugin" / "plugin.json", "{}")  # too deep

    files, _ = discover_agent_content([tmp_path], None)
    assert _kinds(tmp_path, files) == {
        ".claude-plugin/plugin.json": PLUGIN_MANIFEST,
        "hooks/hooks.json": HOOKS_PLUGIN,
        "skills/s/SKILL.md": SKILL,
        "commands/c.md": COMMAND,
        "plugins/inner/.claude-plugin/plugin.json": PLUGIN_MANIFEST,
        "plugins/inner/agents/a.md": AGENT,
    }
    inner = [f for f in files if "inner" in f.path.parts]
    assert all(f.base == nested for f in inner)


def test_user_dir_and_installed_plugins(tmp_path: Path) -> None:
    user = tmp_path / "home" / ".claude"
    _write(user / "skills" / "mine" / "SKILL.md")
    _write(user / "settings.json", "{}")
    installed = user / "plugins" / "cache" / "market" / "tool" / "1.0.0"
    _write(installed / ".claude-plugin" / "plugin.json", "{}")
    _write(installed / "hooks" / "hooks.json", "{}")

    files, _ = discover_agent_content([], user)
    kinds = _kinds(user, files)
    assert kinds["skills/mine/SKILL.md"] == SKILL
    assert kinds["settings.json"] == HOOKS_SETTINGS
    assert kinds["plugins/cache/market/tool/1.0.0/hooks/hooks.json"] == HOOKS_PLUGIN


def test_same_file_reached_twice_is_listed_once(tmp_path: Path) -> None:
    _write(tmp_path / ".claude" / "skills" / "a" / "SKILL.md")
    files, _ = discover_agent_content([tmp_path, tmp_path], None)
    assert len(files) == 1


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs privilege on Windows")
def test_directory_symlinks_are_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write(outside / "evil" / "SKILL.md")
    _write(outside / "agent.md")
    root = tmp_path / "repo"
    (root / ".claude" / "skills").mkdir(parents=True)
    (root / ".claude" / "skills" / "link").symlink_to(outside / "evil", target_is_directory=True)
    (root / ".claude" / "agents").symlink_to(outside, target_is_directory=True)

    assert discover_agent_content([root], None) == ((), False)


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs privilege on Windows")
def test_symlinked_claude_dir_and_file_links(tmp_path: Path) -> None:
    real = tmp_path / "real"
    _write(real / "skills" / "a" / "SKILL.md")
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".claude").symlink_to(real, target_is_directory=True)
    assert discover_agent_content([root], None) == ((), False)

    # A SKILL.md that is itself a (dangling) link is listed: the reader refuses
    # and reports it, which is better than not looking.
    other = tmp_path / "other"
    (other / ".claude" / "skills" / "s").mkdir(parents=True)
    (other / ".claude" / "skills" / "s" / "SKILL.md").symlink_to(tmp_path / "gone")
    files, _ = discover_agent_content([other], None)
    assert [f.kind for f in files] == [SKILL]


def test_file_cap_reports_truncation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for i in range(6):
        _write(tmp_path / ".claude" / "agents" / f"a{i}.md")
    monkeypatch.setattr(agent_content, "MAX_CONTENT_FILES", 4)
    files, truncated = discover_agent_content([tmp_path], None)
    assert len(files) == 4
    assert truncated is True


def test_directory_cap_reports_truncation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for i in range(8):
        _write(tmp_path / ".claude" / "skills" / f"s{i}" / "SKILL.md")
        _write(tmp_path / ".claude" / "commands" / f"d{i}" / "c.md")
    monkeypatch.setattr(agent_content, "_MAX_DIRS", 3)
    _files, truncated = discover_agent_content([tmp_path], None)
    assert truncated is True


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_unreadable_directory_is_skipped_not_fatal(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root ignores permission bits")
    locked = tmp_path / ".claude" / "agents"
    _write(locked / "a.md")
    locked.chmod(0o000)
    try:
        assert discover_agent_content([tmp_path], None) == ((), False)
    finally:
        locked.chmod(0o755)


def test_claude_user_dir_per_os() -> None:
    assert str(claude_user_dir("Linux", {"HOME": "/home/u"})) == "/home/u/.claude"
    assert str(claude_user_dir("Windows", {"USERPROFILE": r"C:\Users\u"})) == r"C:\Users\u\.claude"
    assert claude_user_dir("Linux", {}) is None


def test_os_errors_during_the_walk_are_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path / ".claude" / "skills" / "a" / "SKILL.md")
    _write(tmp_path / ".claude" / "agents" / "a.md")

    def boom(*_args: object, **_kwargs: object) -> object:
        raise OSError("simulated I/O error")

    monkeypatch.setattr(agent_content.os, "scandir", boom)
    assert discover_agent_content([tmp_path], None) == ((), False)

    monkeypatch.undo()
    monkeypatch.setattr(Path, "is_dir", boom)
    assert discover_agent_content([tmp_path], None) == ((), False)

    monkeypatch.undo()
    monkeypatch.setattr(Path, "is_symlink", boom)
    assert agent_content._present(tmp_path / "x") is False
