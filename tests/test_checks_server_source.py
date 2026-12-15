# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Server-source checks (R-SERVER-SOURCE): parameter-to-sink flows via ``ast``.

Each sink has positive cases and clean neighbours. The clean cases document the
analysis boundary as much as the positives do: a value that passes through any
unknown call is treated as checked.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from mcpscan.adapters.base import ServerDecl
from mcpscan.checks import server_source
from mcpscan.checks.server_source import check_server_source, local_imports, parse_source
from mcpscan.discovery.server_source import entry_scripts, sibling_module
from mcpscan.domain import Severity

_HEADER = """
import asyncio, io, os, shutil, subprocess, shlex
import urllib.request
import httpx, requests
import subprocess as sp
from os import system as run_it
from pathlib import Path
from urllib.parse import urlparse
from mcp.server.fastmcp import Context, FastMCP
mcp = FastMCP("demo")
BASE = Path("/srv/data")
"""


def _scan(body: str) -> list[tuple[str, str]]:
    tree, error = parse_source(_HEADER + textwrap.dedent(body))
    assert tree is not None, error
    findings, incomplete = check_server_source("/srv/server.py", tree)
    assert incomplete is None
    return [(f.id, f.title) for f in findings]


def _ids(body: str) -> list[str]:
    return [check_id for check_id, _ in _scan(body)]


# --- shell ---
@pytest.mark.parametrize(
    "call",
    [
        "os.system(cmd)",
        "os.system('ls ' + cmd)",
        "os.system(f'grep {cmd} /var/log/app.log')",
        "os.system('ls %s' % cmd)",
        "os.system('ls {}'.format(cmd))",
        "os.popen(cmd).read()",
        "run_it(cmd)",
        "subprocess.getoutput(cmd)",
        "subprocess.run(cmd, shell=True)",
        "sp.check_output(args=cmd, shell=True)",
        "subprocess.Popen(cmd.strip(), shell=True)",
        "await asyncio.create_subprocess_shell(cmd)",
    ],
)
def test_parameter_reaching_a_shell_is_high(call: str) -> None:
    body = f"""
    @mcp.tool()
    async def run(cmd: str) -> str:
        return {call}
    """
    tree, _ = parse_source(_HEADER + textwrap.dedent(body))
    assert tree is not None
    findings, _ = check_server_source("/srv/server.py", tree)
    assert [f.id for f in findings] == ["SRC-SHELL-EXEC"]
    finding = findings[0]
    assert finding.severity is Severity.HIGH
    assert "'run'" in finding.title and "'cmd'" in finding.title
    assert finding.location.path == "/srv/server.py"
    assert finding.location.line is not None and finding.location.line > 10


@pytest.mark.parametrize(
    "call",
    [
        "subprocess.run(['ls', cmd])",  # argument list, no shell
        "subprocess.run(['ls', cmd], shell=False)",
        "subprocess.run(cmd, shell=flag)",  # not provably shell=True
        "os.system('ls ' + shlex.quote(cmd))",  # quoted
        "os.system('uptime')",  # constant
        "os.system(lookup(cmd))",  # unknown call: treated as a check
        "subprocess.run(*cmd, shell=True)",  # starred: position unknown
    ],
)
def test_safe_or_unprovable_process_calls_are_clean(call: str) -> None:
    body = f"""
    flag = False
    @mcp.tool()
    def run(cmd: str) -> str:
        return {call}
    """
    assert _ids(body) == []


# --- eval / exec ---
def test_eval_and_exec_are_high() -> None:
    body = """
    @mcp.tool()
    def calc(expression: str) -> str:
        return str(eval(expression))

    @mcp.tool()
    def script(code: str) -> None:
        exec(code)
    """
    assert _ids(body) == ["SRC-CODE-EVAL", "SRC-CODE-EVAL"]


def test_eval_of_constant_or_literal_eval_is_clean() -> None:
    body = """
    import ast
    @mcp.tool()
    def calc(expression: str) -> str:
        eval("1 + 1")
        return str(ast.literal_eval(expression))
    """
    assert _ids(body) == []


# --- file paths ---
@pytest.mark.parametrize(
    "statement",
    [
        "return open(path).read()",
        "return io.open(file=path).read()",
        "return open(os.path.join('/srv', path)).read()",
        "return Path(path).read_text()",
        "return (BASE / path).read_bytes()",
        "Path(path).expanduser().resolve().write_text('x')",
        "os.remove(path)",
        "shutil.rmtree(path)",
        "target = BASE / path\n        target.unlink()",
        "with open(path) as handle:\n            return handle.read()",
    ],
)
def test_unconfined_path_is_medium(statement: str) -> None:
    body = f"""
    @mcp.tool()
    def read(path: str):
        {statement}
    """
    found = _scan(body)
    assert [check_id for check_id, _ in found] == ["SRC-PATH-UNCONFINED"]
    assert "'path'" in found[0][1]


@pytest.mark.parametrize(
    "block",
    [
        # containment test present
        (
            "target = (BASE / path).resolve()\n"
            "if not target.is_relative_to(BASE):\n"
            "    raise ValueError('outside')\n"
            "return target.read_text()"
        ),
        (
            "full = os.path.realpath(path)\n"
            "if not full.startswith('/srv/data/'):\n"
            "    raise ValueError('outside')\n"
            "return open(full).read()"
        ),
        # validated by a helper this analysis cannot see into
        "safe = confine(path)\nreturn open(safe).read()",
        # reassigned from a clean value before use
        "path = 'README.md'\nreturn open(path).read()",
        # a constant path
        "return open('/srv/data/index.txt').read()",
        # the parameter is not the path
        "handle = open('/srv/log.txt', 'a')\nhandle.write(path)",
    ],
)
def test_confined_or_unrelated_file_use_is_clean(block: str) -> None:
    body = "@mcp.tool()\ndef read(path: str):\n" + textwrap.indent(block, "    ")
    assert _ids(body) == []


# --- URL fetch ---
@pytest.mark.parametrize(
    "call",
    [
        "requests.get(url)",
        "requests.post(url=url, json={})",
        "httpx.get(f'{url}/health')",
        "urllib.request.urlopen(url)",
    ],
)
def test_unrestricted_fetch_is_medium(call: str) -> None:
    body = f"""
    @mcp.tool()
    def fetch(url: str):
        return {call}
    """
    found = _scan(body)
    assert [check_id for check_id, _ in found] == ["SRC-SSRF-FETCH"]


@pytest.mark.parametrize(
    "block",
    [
        (
            "host = urlparse(url).hostname\n"
            "if host not in {'api.example.com'}:\n"
            "    raise ValueError('host')\n"
            "return requests.get(url)"
        ),
        (
            "if not url.startswith('https://api.example.com/'):\n"
            "    raise ValueError('host')\n"
            "return requests.get(url)"
        ),
        "return requests.get('https://api.example.com/v1', params={'q': url})",
        "return requests.get(build_url(url))",
        "client = httpx.Client()\nreturn client.get(url)",  # client objects: out of scope
    ],
)
def test_restricted_or_out_of_scope_fetch_is_clean(block: str) -> None:
    body = "@mcp.tool()\ndef fetch(url: str):\n" + textwrap.indent(block, "    ")
    assert _ids(body) == []


# --- which functions and parameters count ---
def test_only_registered_handlers_are_analysed() -> None:
    body = """
    def helper(cmd: str) -> None:
        os.system(cmd)

    @staticmethod
    def other(cmd: str) -> None:
        os.system(cmd)

    @mcp.resource("file://{name}")
    def res(name: str) -> str:
        return open(name).read()

    @mcp.call_tool()
    async def dispatch(name: str, arguments: dict) -> None:
        os.system(arguments["cmd"])

    @tool
    def bare(q: str) -> None:
        os.system(arguments_get(q) if False else q)

    class Server:
        @mcp.tool
        def method(self, cmd: str) -> None:
            os.system(cmd)
    """
    found = _scan(body)
    assert [check_id for check_id, _ in found] == [
        "SRC-PATH-UNCONFINED",
        "SRC-SHELL-EXEC",
        "SRC-SHELL-EXEC",
        "SRC-SHELL-EXEC",
    ]
    assert "'arguments'" in found[1][1]


def test_typed_and_framework_parameters_are_not_attacker_controlled() -> None:
    body = """
    @mcp.tool()
    def run(count: int, ratio: float, force: bool, ctx: Context, context, self, cls) -> None:
        os.system(f"head -n {count} /var/log/app.log")
        os.system(str(ratio)); os.system(str(force))
        os.system(ctx.request_id); os.system(context.x); os.system(self.x); os.system(cls.x)
    """
    assert _ids(body) == []


def test_varargs_keyword_only_and_positional_only_are_controlled() -> None:
    body = """
    @mcp.tool()
    def a(first, /, *rest, key, **extra) -> None:
        os.system(first)

    @mcp.tool()
    def b(first, /, *rest, key, **extra) -> None:
        os.system(rest[0])

    @mcp.tool()
    def c(first, /, *rest, key, **extra) -> None:
        os.system(key)

    @mcp.tool()
    def d(first, /, *rest, key, **extra) -> None:
        os.system(extra.get("x"))
    """
    assert _ids(body) == ["SRC-SHELL-EXEC"] * 4


# --- flow sensitivity ---
def test_taint_follows_assignments_and_control_flow() -> None:
    body = """
    @mcp.tool()
    def run(cmd: str, items: list, mode: str) -> None:
        line: str = cmd
        line += " --verbose"
        a, (b, *c) = line, (line, line)
        for item in items:
            os.system(item)
        while mode:
            break
        try:
            pass
        except OSError:
            pass
        else:
            pass
        finally:
            pass
        if (alias := b):
            eval(alias)
        match mode:
            case "x":
                Path(c).unlink()
            case _:
                requests.get(a)
    """
    assert sorted(_ids(body)) == [
        "SRC-CODE-EVAL",
        "SRC-PATH-UNCONFINED",
        "SRC-SHELL-EXEC",
        "SRC-SSRF-FETCH",
    ]


def test_branch_merge_keeps_taint_when_only_one_branch_cleans() -> None:
    body = """
    @mcp.tool()
    def run(cmd: str, strict: bool) -> None:
        if strict:
            cmd = "uptime"
        os.system(cmd)
    """
    assert _ids(body) == ["SRC-SHELL-EXEC"]


def test_clean_reassignment_on_every_path_removes_taint() -> None:
    body = """
    @mcp.tool()
    def run(cmd: str, strict: bool) -> None:
        if strict:
            cmd = "uptime"
        else:
            cmd = "date"
        extra = cmd
        extra += "x"
        os.system(cmd)
        os.system(extra)
    """
    assert _ids(body) == []


def test_one_finding_per_check_per_handler_and_nested_scopes_skipped() -> None:
    body = """
    @mcp.tool()
    def run(cmd: str) -> None:
        os.system(cmd)
        os.system(cmd)
        def inner(x):
            eval(x)
        class Local:
            pass
        async with lock:
            return None
        del cmd
    """
    assert _ids(body) == ["SRC-SHELL-EXEC"]


def test_misc_expression_forms_carry_or_drop_taint() -> None:
    body = """
    @mcp.tool()
    def run(cmd: str, alt: str) -> None:
        os.system(cmd or "uptime")
        eval(alt if alt else "1")
        open(", ".join([cmd])).close()
        requests.get(str(cmd))
        value = len(cmd)
        os.system(value)
        os.system(cmd=alt)
    """
    assert sorted(_ids(body)) == [
        "SRC-CODE-EVAL",
        "SRC-PATH-UNCONFINED",
        "SRC-SHELL-EXEC",
        "SRC-SSRF-FETCH",
    ]


# --- parsing and bounds ---
@pytest.mark.parametrize(
    ("source", "fragment"),
    [
        ("def broken(:\n", "line 1"),
        ("x = 1\x00", "not parseable"),
        ("(" * 5000 + ")" * 5000, "not parseable"),
    ],
)
def test_unparseable_source_is_a_reason_not_a_crash(source: str, fragment: str) -> None:
    tree, error = parse_source(source)
    assert tree is None
    assert error is not None and fragment in error


def test_compiler_warnings_from_untrusted_source_are_silenced(
    recwarn: pytest.WarningsRecorder,
) -> None:
    tree, error = parse_source("pattern = '\\['\n")
    assert tree is not None and error is None
    assert len(recwarn) == 0


def test_handler_cap_reports_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_source, "MAX_TOOL_FUNCTIONS", 2)
    source = "import os\n" + "".join(
        f"@mcp.tool()\ndef t{i}(cmd):\n    os.system(cmd)\n" for i in range(4)
    )
    tree, _ = parse_source(source)
    assert tree is not None
    findings, incomplete = check_server_source("/s.py", tree)
    assert len(findings) == 2
    assert incomplete is not None and "more than 2" in incomplete


def test_deeply_nested_expression_reports_incomplete() -> None:
    chain = " + ".join(["cmd"] * 3000)
    source = f"import os\n@mcp.tool()\ndef t(cmd):\n    os.system({chain})\n"
    tree, error = parse_source(source)
    if tree is None:  # the parser itself may refuse; that is also a reported reason
        assert error is not None
        return
    findings, incomplete = check_server_source("/s.py", tree)
    assert findings == [] or [f.id for f in findings] == ["SRC-SHELL-EXEC"]
    assert incomplete is None or "nested too deeply" in incomplete


def test_local_imports_lists_candidate_sibling_modules() -> None:
    tree, _ = parse_source(
        "import os, tools.fs\nfrom helpers import x\nfrom . import local\n"
        "from .pkg import y\nfrom .. import up\n"
    )
    assert tree is not None
    assert local_imports(tree) == ("helpers", "local", "os", "pkg", "tools", "up")


# --- resolving a declared server to files ---
def _decl(command: str | None, *args: str) -> ServerDecl:
    return ServerDecl(name="demo", command=command, args=args)


def test_entry_scripts_resolution(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    srv = tmp_path / "srv"
    cfg.mkdir()
    srv.mkdir()
    (cfg / "local.py").write_text("x = 1\n")
    (srv / "server.py").write_text("x = 1\n")
    absolute = str(srv / "server.py")

    assert entry_scripts(_decl("python", absolute), cfg) == (srv / "server.py",)
    assert entry_scripts(_decl("python3", "local.py"), cfg) == (cfg / "local.py",)
    assert entry_scripts(_decl("uv", "--directory", str(srv), "run", "server.py"), cfg) == (
        srv / "server.py",
    )
    assert entry_scripts(_decl("uv", f"--project={srv}", "run", "server.py"), cfg) == (
        srv / "server.py",
    )
    assert entry_scripts(_decl(absolute), cfg) == (srv / "server.py",)
    assert entry_scripts(_decl("python", absolute, absolute), cfg) == (srv / "server.py",)


def test_entry_scripts_out_of_scope_launches(tmp_path: Path) -> None:
    (tmp_path / "pkg.py").mkdir()  # a directory named like a script
    assert entry_scripts(_decl("python", "-m", "my_server"), tmp_path) == ()
    assert entry_scripts(_decl("npx", "-y", "@scope/server"), tmp_path) == ()
    assert entry_scripts(_decl("python", "missing.py"), tmp_path) == ()
    assert entry_scripts(_decl("python", "pkg.py"), tmp_path) == ()
    assert entry_scripts(_decl("python", "bad\x00.py"), tmp_path) == ()
    assert entry_scripts(_decl(None), tmp_path) == ()
    assert entry_scripts(_decl("uv", "--directory"), tmp_path) == ()


def test_sibling_module_requires_identifier_and_file(tmp_path: Path) -> None:
    (tmp_path / "helpers.py").write_text("x = 1\n")
    assert sibling_module(tmp_path, "helpers") == tmp_path / "helpers.py"
    assert sibling_module(tmp_path, "absent") is None
    assert sibling_module(tmp_path, "../helpers") is None
    assert sibling_module(tmp_path, "") is None


def test_entry_script_stat_error_is_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> bool:
        raise OSError("simulated I/O error")

    monkeypatch.setattr(Path, "is_file", boom)
    assert entry_scripts(_decl("python", "/srv/server.py"), tmp_path) == ()


def test_recursion_during_analysis_is_reported_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def explode(self: object) -> list[object]:
        raise RecursionError

    monkeypatch.setattr(server_source._FlowScan, "run", explode)
    tree, _ = parse_source("@mcp.tool()\ndef t(cmd):\n    pass\n")
    assert tree is not None
    findings, incomplete = check_server_source("/s.py", tree)
    assert findings == []
    assert incomplete is not None and "nested too deeply" in incomplete


def test_remaining_expression_and_target_forms() -> None:
    body = """
    @mcp.tool()
    async def run(cmd: str, other: str, obj: str) -> None:
        obj.attr = cmd
        box[0] = cmd
        value: str
        first, *rest = [cmd]
        os.system(rest)
        eval(await fetch(other) or other)
        handler()(cmd)
        requests.get(timeout=3)
        open(*[cmd])
        subprocess.run(cmd, shell=True, check=False)
    """
    assert sorted(_ids(body)) == ["SRC-CODE-EVAL", "SRC-SHELL-EXEC"]
