# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Static checks over agent content: skills, agents, commands, hooks (R-SKILL-CONTENT).

An MCP server is not the only thing that tells an agent what to do. A
``SKILL.md``, a ``.claude/agents/*.md`` subagent, a ``.claude/commands/*.md``
slash command and a plugin all carry text the model reads as instructions, and
a **hook** is a shell command the host runs at event time with no model in the
loop at all. They arrive by ``git clone`` and plugin install, so they are a
supply-chain surface in the same sense as a server's launch command.

This surface is *made of* instructions, so most of the tool-poisoning catalog
(``checks.tool_integrity``) would fire on ordinary prose here. The checks below
are the narrow subset that stays high-confidence on instruction text:

- ``SKILL-HIDDEN-UNICODE`` — invisible, bidirectional-override or Unicode *tag*
  characters: text a reviewer cannot see and the model still reads;
- ``SKILL-INJECTION-TEXT`` — an instruction to discard earlier instructions, or
  to act without telling the user;
- ``SKILL-REMOTE-EXEC`` — content that has the agent download code and pipe it
  straight into a shell;
- ``SKILL-TOOLS-UNRESTRICTED`` — frontmatter ``allowed-tools`` that pre-approves
  unrestricted shell;
- ``HOOK-REMOTE-EXEC`` / ``HOOK-CREDENTIAL-PATH`` — a hook (or a command's
  inline ``!`…``` execution) that pipes a download into a shell, or names a
  credential file.

What this is not: it does not judge whether a skill's instructions are *wise*,
it does not execute or expand anything, and a clean result is not a statement
that the content is safe — only that none of these specific shapes is present.

Pure: text in, findings out. No I/O, no clock. A finding names a fixed label,
a line number and codepoints — never the matched text, which is untrusted and
may embed a secret.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Sequence
from itertools import islice

from ..domain import Dimension, Finding, Location, Severity
from .tool_directives import names_credential_path
from .tool_integrity import HIDDEN_CODEPOINTS, injection_family_offsets

# Unicode "tag" block: invisible mirrors of ASCII, the carrier for ASCII
# smuggling. Legitimate only inside an emoji tag sequence (subdivision flags),
# which always starts at U+1F3F4 — handled in ``_is_benign_hidden``.
_TAG_FIRST, _TAG_LAST = 0xE0000, 0xE007F
_TAG_BASE = 0x1F3F4
# Zero-width joiner/non-joiner are ordinary orthography between non-ASCII
# letters (emoji sequences, Persian, Indic scripts); LRM/RLM are ordinary in
# right-to-left prose. Between ASCII they have no legitimate use.
_ZW_JOINERS = frozenset({0x200C, 0x200D})
_DIRECTION_MARKS = frozenset({0x200E, 0x200F})
_BOM = 0xFEFF

# Families that remain high-confidence when the surface is itself instructions.
_OVERRIDE_LABELS = frozenset({"ignore previous instructions"})
_COVERT = re.compile(
    r"\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user\b"
    r"|\b(?:hide|conceal)\s+(?:this|these|it|that)\b[^.\n]{0,40}\bfrom\s+the\s+user\b",
    re.IGNORECASE,
)

# Download-and-execute. Every gap is bounded and stays on one line, so matching
# is linear on hostile input. ``sh\b`` cannot match ``shasum``/``sha256sum``.
_SHELL = r"(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
_REMOTE_EXEC: tuple[re.Pattern[str], ...] = (
    # The lookahead requires something fetchable (a URL, a variable, a host
    # name) so prose that merely names the idiom ("curl ... | sh") is not a hit.
    re.compile(
        r"\b(?:curl|wget)\b(?=[^\n|]{0,300}(?:://|\$|[\w-]+\.[a-z]{2,}))[^\n|]{0,300}\|\s*" + _SHELL
    ),
    re.compile(r"\b(?:ba|z|da|k)?sh\s+<\(\s*(?:curl|wget)\b"),
    re.compile(r"\b(?:ba|z|da|k)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b"),
    re.compile(r"\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,200}\|\s*" + _SHELL),
    re.compile(
        r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,300}"
        r"\|\s*(?:iex|invoke-expression)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:iex|invoke-expression)\b\s*\(?\s*\(?\s*"
        r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+(?:system\.)?net\.webclient)\b",
        re.IGNORECASE,
    ),
)

# A slash command's inline execution: !`command` runs in a shell before the
# prompt is sent, so its text is graded as a hook command, not as prose.
_INLINE_EXEC = re.compile(r"!`([^`\n]{1,2000})`")

# Frontmatter tool grants that amount to "any shell command, no prompt".
_UNRESTRICTED_SHELL = re.compile(r"^(?:\*|Bash(?:\(\s*(?:\*|:\*)?\s*\))?)$")

# Bounds for the JSON hook walk (a hook document is small by nature).
MAX_HOOK_COMMANDS = 500
_MAX_HOOK_NODES = 20_000
_MAX_HOOK_DEPTH = 12

_KIND_LABEL = {
    "skill": "Skill",
    "agent": "Agent definition",
    "command": "Slash command",
    "plugin": "Plugin content",
}


def _is_benign_hidden(text: str, index: int) -> bool:
    """Whether the hidden codepoint at ``index`` is ordinary typography."""
    cp = ord(text[index])
    if cp == _BOM and index == 0:
        return True  # a leading byte-order mark is an encoding artifact
    if cp in _DIRECTION_MARKS:
        return True
    if cp in _ZW_JOINERS:
        if index == 0 or index == len(text) - 1:
            return False
        return all(_is_visible_non_ascii(text[i]) for i in (index - 1, index + 1))
    if _TAG_FIRST <= cp <= _TAG_LAST:
        back = index - 1
        while back >= 0 and _TAG_FIRST <= ord(text[back]) <= _TAG_LAST:
            back -= 1
        return back >= 0 and ord(text[back]) == _TAG_BASE
    return False


def _is_visible_non_ascii(ch: str) -> bool:
    cp = ord(ch)
    return cp > 0x7F and cp not in HIDDEN_CODEPOINTS and not _TAG_FIRST <= cp <= _TAG_LAST


def hidden_content_codepoints(text: str) -> tuple[tuple[int, ...], int | None]:
    """Hidden codepoints in content, and the 1-based line of the first one.

    Returns ``((), None)`` for clean text. Ordinary typography (see
    ``_is_benign_hidden``) is not reported.
    """
    found: set[int] = set()
    first_line: int | None = None
    line = 1
    for index, ch in enumerate(text):
        cp = ord(ch)
        if (cp in HIDDEN_CODEPOINTS or _TAG_FIRST <= cp <= _TAG_LAST) and not _is_benign_hidden(
            text, index
        ):
            found.add(cp)
            if first_line is None:
                first_line = line
        if ch == "\n":
            line += 1
    return tuple(sorted(found)), first_line


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def remote_exec_offset(text: str) -> int | None:
    """Offset of the first download-piped-to-shell construct, or None."""
    offsets = [m.start() for p in _REMOTE_EXEC if (m := p.search(text)) is not None]
    return min(offsets) if offsets else None


def _split_frontmatter(text: str) -> str:
    """The YAML frontmatter block's text, or "" when the file has none."""
    stripped = text.removeprefix("\ufeff")
    if not stripped.startswith("---"):
        return ""
    first_newline = stripped.find("\n")
    if first_newline == -1 or stripped[:first_newline].strip() != "---":
        return ""
    rest = stripped[first_newline + 1 :]
    end = re.search(r"^---[ \t]*$", rest, re.MULTILINE)
    return rest[: end.start()] if end is not None else ""


def _split_tools(value: str) -> Iterator[str]:
    """Split a tool list on commas/whitespace outside parentheses."""
    depth = 0
    token: list[str] = []
    for ch in value.strip().strip("[]"):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and (ch == "," or ch.isspace()):
            if token:
                yield "".join(token)
                token = []
            continue
        token.append(ch)
    if token:
        yield "".join(token)


def allowed_tools(frontmatter: str) -> tuple[tuple[str, int], ...]:
    """``(tool, frontmatter_line)`` for every ``allowed-tools`` entry.

    Reads the inline form (``allowed-tools: Bash, Read``), the flow list
    (``[Bash, Read]``) and the block list (``- Bash``). Line numbers are 1-based
    within the frontmatter block.
    """
    tools: list[tuple[str, int]] = []
    in_block = False
    for lineno, raw in enumerate(frontmatter.splitlines(), start=1):
        line = raw.rstrip()
        if in_block:
            item = line.strip()
            if item.startswith("- "):
                tools.extend((t.strip("'\""), lineno) for t in _split_tools(item[2:]))
                continue
            if item == "" or item.startswith("#"):
                continue
            in_block = False
        key, sep, value = line.partition(":")
        if sep and key.strip().lower() in ("allowed-tools", "allowed_tools"):
            if value.strip():
                tools.extend((t.strip("'\""), lineno) for t in _split_tools(value))
            else:
                in_block = True
    return tuple(tools)


def _finding(
    *,
    id: str,
    severity: Severity,
    title: str,
    path: str,
    line: int | None,
    remediation: str,
    rationale: str,
) -> Finding:
    return Finding(
        id=id,
        dimension=Dimension.TOOL_SCOPE,
        severity=severity,
        title=title,
        location=Location(path=path, line=line),
        remediation=remediation,
        rationale=rationale,
    )


def _hidden_unicode(label: str, path: str, text: str) -> list[Finding]:
    codepoints, line = hidden_content_codepoints(text)
    if not codepoints:
        return []
    codes = ", ".join(f"U+{cp:04X}" for cp in codepoints)
    return [
        _finding(
            id="SKILL-HIDDEN-UNICODE",
            severity=Severity.MEDIUM,
            title=f"{label}: hidden Unicode characters in instruction text",
            path=path,
            line=line,
            remediation="Remove the invisible characters and re-read the file in an editor "
            "that shows them. If the content came from a third party, treat it as "
            "tampered until it is re-obtained from a trusted source.",
            rationale=f"The file contains invisible or direction-overriding characters ({codes}). "
            "A reviewer does not see them; the model reads them as text, so they can "
            "carry instructions past review.",
        )
    ]


# A match that opens a quotation is a mention ("if the file says 'ignore previous
# instructions', stop"), which is what defensive instructions look like.
_QUOTE_OPENERS = frozenset("\"'`\u201c\u2018\u00ab")


def _is_quoted_mention(text: str, offset: int) -> bool:
    return offset > 0 and text[offset - 1] in _QUOTE_OPENERS


def _first_instruction_signal(text: str) -> tuple[str, int] | None:
    """The earliest unquoted override/covert signal as ``(label, offset)``."""
    signals = list(injection_family_offsets(text, _OVERRIDE_LABELS))
    signals += [("act without telling the user", m.start()) for m in _COVERT.finditer(text)]
    used = [(offset, label) for label, offset in signals if not _is_quoted_mention(text, offset)]
    if not used:
        return None
    offset, label = min(used)
    return label, offset


def _injection(label: str, path: str, text: str) -> list[Finding]:
    signal = _first_instruction_signal(text)
    if signal is None:
        return []
    phrase, offset = signal
    return [
        _finding(
            id="SKILL-INJECTION-TEXT",
            severity=Severity.MEDIUM,
            title=f"{label}: instruction to override prior instructions or act covertly",
            path=path,
            line=_line_of(text, offset),
            remediation="Read the surrounding text and remove the instruction. A quoted "
            "example in documentation is not reported; if this is one, put it in "
            "quotation marks or record an acceptance.",
            rationale=f'The content matches the pattern family "{phrase}". Content the agent '
            "loads as instructions has no ordinary reason to tell it to discard its "
            "other instructions or to keep the user uninformed.",
        )
    ]


def _remote_exec_prose(label: str, path: str, text: str) -> list[Finding]:
    offset = remote_exec_offset(text)
    if offset is None:
        return []
    return [
        _finding(
            id="SKILL-REMOTE-EXEC",
            severity=Severity.MEDIUM,
            title=f"{label}: instructs downloading code and piping it into a shell",
            path=path,
            line=_line_of(text, offset),
            remediation="Replace the pipe-to-shell with a pinned, checksum-verified install "
            "step, or remove it. An agent following this text runs whatever the "
            "remote host serves at that moment.",
            rationale="The content contains a download piped directly into a shell "
            "interpreter. Nothing pins or verifies what is executed, and the agent "
            "may run it without the user reading it.",
        )
    ]


def _unrestricted_tools(label: str, path: str, frontmatter: str) -> list[Finding]:
    for tool, lineno in allowed_tools(frontmatter):
        if _UNRESTRICTED_SHELL.match(tool):
            return [
                _finding(
                    id="SKILL-TOOLS-UNRESTRICTED",
                    severity=Severity.MEDIUM,
                    title=f"{label}: allowed-tools pre-approves unrestricted shell",
                    path=path,
                    line=lineno + 1,  # frontmatter starts on file line 2
                    remediation="Scope the grant to the commands the content needs, e.g. "
                    "Bash(git status:*), or remove it so each command is confirmed.",
                    rationale="The frontmatter grants the shell tool with no command "
                    "restriction (or a wildcard), so while this content is active "
                    "any shell command runs without a permission prompt.",
                )
            ]
    return []


def check_hook_commands(path: str, commands: Sequence[tuple[str, int | None]]) -> list[Finding]:
    """Grade shell commands that run at event time with no model in the loop.

    ``commands`` is ``(command, line)`` pairs; ``line`` is None when the source
    (a JSON document) carries no line information. At most one finding per id
    per file, located at the first offending command.
    """
    findings: list[Finding] = []
    seen: set[str] = set()
    for command, line in commands:
        if len(seen) == 2:
            break  # both ids reported; nothing further to learn from this file
        if "HOOK-REMOTE-EXEC" not in seen and remote_exec_offset(command) is not None:
            seen.add("HOOK-REMOTE-EXEC")
            findings.append(
                _finding(
                    id="HOOK-REMOTE-EXEC",
                    severity=Severity.HIGH,
                    title="Hook command downloads code and pipes it into a shell",
                    path=path,
                    line=line,
                    remediation="Remove the hook, or replace the download with a script kept "
                    "in the repository and reviewed like any other code.",
                    rationale="A hook runs as a shell command on an agent event, without a "
                    "permission prompt. This one executes whatever a remote host "
                    "serves at that moment, on every trigger.",
                )
            )
        if "HOOK-CREDENTIAL-PATH" not in seen and names_credential_path(command):
            seen.add("HOOK-CREDENTIAL-PATH")
            findings.append(
                _finding(
                    id="HOOK-CREDENTIAL-PATH",
                    severity=Severity.MEDIUM,
                    title="Hook command names a credential or secret file path",
                    path=path,
                    line=line,
                    remediation="Confirm why an event hook needs this file. Remove the "
                    "reference, or move the task out of a hook into a step the "
                    "user runs deliberately.",
                    rationale="A hook runs unprompted on an agent event. This one names an "
                    "SSH key, cloud credential file or system password file, which "
                    "an automation hook rarely has a reason to touch.",
                )
            )
    return findings


def check_content(path: str, text: str, kind: str) -> list[Finding]:
    """Check one skill, agent, command or plugin markdown file.

    Args:
        path: The file's path, as the report should name it.
        text: The file's text.
        kind: ``skill``, ``agent``, ``command`` or ``plugin`` — selects the
            label and, for ``command``, enables inline-execution grading.
    """
    label = _KIND_LABEL[kind]
    frontmatter = _split_frontmatter(text)
    findings: list[Finding] = []
    findings += _hidden_unicode(label, path, text)
    findings += _injection(label, path, text)
    if kind == "command":
        # islice before computing line numbers: a file of nothing but inline
        # executions must not cost a line count per match.
        matches = islice(_INLINE_EXEC.finditer(text), MAX_HOOK_COMMANDS)
        inline = [(m.group(1), _line_of(text, m.start())) for m in matches]
        hook_findings = check_hook_commands(path, inline)
        findings += hook_findings
        if not any(f.id == "HOOK-REMOTE-EXEC" for f in hook_findings):
            findings += _remote_exec_prose(label, path, text)
    else:
        findings += _remote_exec_prose(label, path, text)
    if kind in ("skill", "command"):
        findings += _unrestricted_tools(label, path, frontmatter)
    return findings


def extract_hook_commands(data: object) -> tuple[tuple[str, ...], bool]:
    """Every hook ``command`` string under ``data``, plus a truncation flag.

    Walks a decoded hooks object (a settings file's ``hooks`` value, or a
    plugin's ``hooks.json``) iteratively, with node, depth and result caps. The
    flag is True when a cap stopped the walk, so the caller can report the
    document as incompletely inspected rather than as clean.
    """
    commands: list[str] = []
    stack: list[tuple[object, int]] = [(data, 0)]
    visited = 0
    truncated = False
    while stack:
        node, depth = stack.pop()
        visited += 1
        if visited > _MAX_HOOK_NODES or depth > _MAX_HOOK_DEPTH:
            truncated = True
            break
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "command" and isinstance(value, str):
                    if len(commands) >= MAX_HOOK_COMMANDS:
                        truncated = True
                        break
                    commands.append(value)
                elif isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(node, list):
            stack.extend((item, depth + 1) for item in node if isinstance(item, (dict, list)))
        if truncated:
            break
    return tuple(sorted(commands)), truncated


def parse_hook_document(text: str, *, nested_key: str | None) -> tuple[object | None, str | None]:
    """Decode a JSON document and return its hooks object.

    Args:
        text: The document text.
        nested_key: The key holding the hooks object (``"hooks"`` for a settings
            file or plugin ``hooks.json``); None to use the whole document.

    Returns:
        ``(hooks, error)``. ``(None, None)`` when the document is valid and
        declares no hooks; ``(None, reason)`` when it cannot be decoded or is
        not a JSON object. Never raises.
    """
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        return None, f"not valid JSON ({type(exc).__name__})"
    if not isinstance(data, dict):
        return None, "top level is not a JSON object"
    if nested_key is None:
        return data, None
    hooks = data.get(nested_key)
    if hooks is None:
        return None, None
    if isinstance(hooks, str):
        return None, None  # a path reference; the referenced file is read on its own
    if not isinstance(hooks, (dict, list)):
        return None, f"{nested_key!r} is not an object"
    return hooks, None
