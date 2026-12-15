# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Resolve a declared MCP server to the local Python files it launches.

The I/O half of R-SERVER-SOURCE (``checks.server_source`` is pure). A server is
in scope only when its launch command names a ``.py`` file that exists on this
machine — ``python /srv/server.py``, ``uv --directory /srv run server.py``.
Servers started as ``python -m package``, through ``npx``/``uvx``, from a
container, or written in another language are out of scope: locating their
source would mean running a package manager or another interpreter, which this
tool does not do. Nothing here reads file contents or executes anything.
"""

from __future__ import annotations

from pathlib import Path

from ..adapters.base import ServerDecl

MAX_FILES_PER_SERVER = 25
_DIRECTORY_FLAGS = frozenset({"--directory", "--project", "--cwd"})


def _launch_directory(args: tuple[str, ...]) -> Path | None:
    """The directory a ``--directory``-style flag names, if any."""
    for index, arg in enumerate(args):
        if arg in _DIRECTORY_FLAGS and index + 1 < len(args):
            return Path(args[index + 1])
        flag, sep, value = arg.partition("=")
        if sep and flag in _DIRECTORY_FLAGS and value:
            return Path(value)
    return None


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def entry_scripts(decl: ServerDecl, config_dir: Path) -> tuple[Path, ...]:
    """Existing ``.py`` files named on the server's launch command.

    A relative path is tried against the launch command's own directory flag
    first, then against the directory holding the config file.
    """
    tokens = [decl.command or "", *decl.args]
    bases = [b for b in (_launch_directory(decl.args), config_dir) if b is not None]
    found: list[Path] = []
    for token in tokens:
        if not token.lower().endswith(".py") or "\x00" in token:
            continue
        candidate = Path(token)
        options = [candidate] if candidate.is_absolute() else [base / candidate for base in bases]
        for option in options:
            if _is_file(option) and option not in found:
                found.append(option)
                break
    return tuple(found)


def sibling_module(directory: Path, name: str) -> Path | None:
    """``directory/name.py`` when it exists and ``name`` is a plain identifier."""
    if not name.isidentifier():
        return None
    candidate = directory / f"{name}.py"
    return candidate if _is_file(candidate) else None
