# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Source checks of locally installed Python MCP servers (R-SERVER-SOURCE).

Config and manifest checks grade what a server *declares*. This module reads the
server's own Python source and reports the cases where a **tool parameter**
(input the model controls, and so, under prompt injection, an attacker controls)
reaches a dangerous call inside the same function:

- ``SRC-SHELL-EXEC`` — a shell: ``os.system``, ``os.popen``,
  ``subprocess.*(…, shell=True)``, ``subprocess.getoutput``,
  ``asyncio.create_subprocess_shell``;
- ``SRC-CODE-EVAL`` — ``eval`` / ``exec``;
- ``SRC-PATH-UNCONFINED`` — a file open/read/write/delete, in a function that
  contains no containment test at all;
- ``SRC-SSRF-FETCH`` — an HTTP fetch of the parameter as a URL, in a function
  that never parses or tests the URL.

**Scope — what ``ast`` can prove, and no more.** The analysis is parse-only (the
source is never imported or executed), per function, and follows a value
through assignments, f-strings, concatenation, path joins and method calls on
it. It does not follow a value into or out of another function: a parameter
passed to a helper is treated as checked by that helper. That choice trades
recall for precision — a server that validates input in a helper is not
flagged, and a server that launders input through a helper is not caught. A
clean result therefore means "none of these direct flows exist", not "this
server is safe". Only functions registered as MCP handlers (``@x.tool``,
``@x.call_tool``, ``@x.resource``, ``@x.read_resource``) are analysed; ``int``,
``float`` and ``bool`` parameters and the framework ``Context`` are not
treated as attacker-controlled.

Pure: source text in, findings out. Findings name the function, the parameter
and the sink — identifiers and fixed labels only, never source text.
"""

from __future__ import annotations

import ast
import warnings
from dataclasses import dataclass

from ..domain import Dimension, Finding, Location, Severity

MAX_TOOL_FUNCTIONS = 500

_HANDLER_DECORATORS = frozenset({"tool", "call_tool", "resource", "read_resource"})
_INERT_ANNOTATIONS = frozenset({"int", "float", "bool", "Context"})
_INERT_PARAM_NAMES = frozenset({"self", "cls", "ctx", "context"})

_SHELL_SINKS = frozenset(
    {
        "os.system",
        "os.popen",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "asyncio.create_subprocess_shell",
        "asyncio.subprocess.create_subprocess_shell",
    }
)
_SUBPROCESS_RUNNERS = frozenset(
    {
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
    }
)
_EVAL_SINKS = frozenset({"eval", "exec"})
_PATH_SINKS = frozenset(
    {"open", "io.open", "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree", "os.listdir"}
)
_PATH_METHODS = frozenset(
    {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir"}
)
_HTTP_VERBS = ("get", "post", "put", "patch", "delete", "head", "stream")
_FETCH_SINKS = frozenset(
    {f"{lib}.{verb}" for lib in ("requests", "httpx") for verb in _HTTP_VERBS}
    | {"urllib.request.urlopen", "urllib.request.urlretrieve"}
)

# Calls whose result still carries the caller's input.
_PASS_THROUGH = frozenset(
    {
        "str",
        "repr",
        "format",
        "os.fspath",
        "os.path.join",
        "os.path.expanduser",
        "os.path.expandvars",
        "os.path.abspath",
        "os.path.normpath",
        "os.path.realpath",
        "pathlib.Path",
        "pathlib.PurePath",
    }
)
_ARG_CARRYING_METHODS = frozenset({"format", "join", "joinpath"})

# Evidence, anywhere in the function, that the value is tested before use.
_PATH_GUARDS = frozenset(
    {"is_relative_to", "relative_to", "commonpath", "commonprefix", "startswith"}
)
_URL_GUARD_CALLS = frozenset({"urlparse", "urlsplit", "startswith"})
_URL_GUARD_ATTRS = frozenset({"hostname", "netloc"})

_FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True)
class _Hit:
    check_id: str
    line: int
    param: str
    sink: str


def _aliases(tree: ast.Module) -> dict[str, str]:
    """Map each imported local name to the dotted name it stands for."""
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname is not None:
                    names[alias.asname] = alias.name
                else:
                    top = alias.name.split(".", 1)[0]
                    names[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return names


def _dotted(node: ast.expr, aliases: dict[str, str]) -> str | None:
    """Resolve ``a.b.c`` (through import aliases) to a dotted name, else None."""
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(aliases.get(current.id, current.id))
    return ".".join(reversed(parts))


def _last_segment(node: ast.expr) -> str | None:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _is_handler(func: _FunctionNode) -> bool:
    for decorator in func.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if _last_segment(target) in _HANDLER_DECORATORS:
            return True
    return False


def _controlled_params(func: _FunctionNode) -> dict[str, str]:
    """Parameters the caller controls, as an initial ``name -> origin`` map."""
    args = func.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    params += [a for a in (args.vararg, args.kwarg) if a is not None]
    env: dict[str, str] = {}
    for param in params:
        if param.arg in _INERT_PARAM_NAMES:
            continue
        if param.annotation is not None and _last_segment(param.annotation) in _INERT_ANNOTATIONS:
            continue
        env[param.arg] = param.arg
    return env


class _FlowScan:
    """Flow-sensitive, single-function scan from handler parameters to sinks."""

    def __init__(self, func: _FunctionNode, aliases: dict[str, str]) -> None:
        self._aliases = aliases
        self._func = func
        self.hits: list[_Hit] = []
        calls = [n for n in ast.walk(func) if isinstance(n, ast.Call)]
        call_names = {_last_segment(c.func) for c in calls}
        attrs = {n.attr for n in ast.walk(func) if isinstance(n, ast.Attribute)}
        self._path_guarded = bool(call_names & _PATH_GUARDS)
        self._url_guarded = bool(call_names & _URL_GUARD_CALLS) or bool(attrs & _URL_GUARD_ATTRS)

    def run(self) -> list[_Hit]:
        self._block(self._func.body, _controlled_params(self._func))
        return self.hits

    # --- where a value came from -------------------------------------------
    def _origin(self, node: ast.expr | None, env: dict[str, str]) -> str | None:
        """The handler parameter ``node`` derives from, or None."""
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred, ast.Await)):
            return self._origin(node.value, env)
        if isinstance(node, ast.FormattedValue):
            return self._origin(node.value, env)
        if isinstance(node, ast.JoinedStr):
            return self._first(node.values, env)
        if isinstance(node, ast.BinOp):
            return self._origin(node.left, env) or self._origin(node.right, env)
        if isinstance(node, ast.BoolOp):
            return self._first(node.values, env)
        if isinstance(node, ast.IfExp):
            return self._origin(node.body, env) or self._origin(node.orelse, env)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._first(node.elts, env)
        if isinstance(node, ast.NamedExpr):
            return self._origin(node.value, env)
        if isinstance(node, ast.Call):
            return self._call_origin(node, env)
        return None

    def _first(self, nodes: list[ast.expr], env: dict[str, str]) -> str | None:
        for node in nodes:
            origin = self._origin(node, env)
            if origin is not None:
                return origin
        return None

    def _call_origin(self, call: ast.Call, env: dict[str, str]) -> str | None:
        arg_origin = self._first([*call.args, *(k.value for k in call.keywords)], env)
        if isinstance(call.func, ast.Attribute):
            receiver = self._origin(call.func.value, env)
            if receiver is not None:
                return receiver  # a method on the value: .strip(), .get(), .resolve()
            if call.func.attr in _ARG_CARRYING_METHODS:
                return arg_origin
        name = _dotted(call.func, self._aliases)
        if name in _PASS_THROUGH:
            return arg_origin
        return None  # any other call: treated as a check or a new value

    # --- statements, in order ------------------------------------------------
    def _block(self, statements: list[ast.stmt], env: dict[str, str]) -> None:
        for statement in statements:
            self._statement(statement, env)

    def _branches(self, bodies: list[list[ast.stmt]], env: dict[str, str]) -> None:
        merged: dict[str, str] = {}
        for body in bodies:
            branch = dict(env)
            self._block(body, branch)
            for name, origin in branch.items():
                merged.setdefault(name, origin)
        env.clear()
        env.update(merged)

    def _statement(self, node: ast.stmt, env: dict[str, str]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return  # a nested scope is not this handler's flow
        if isinstance(node, ast.Assign):
            self._check(node.value, env)
            origin = self._origin(node.value, env)
            for target in node.targets:
                self._bind(target, origin, env)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self._check(node.value, env)
                self._bind(node.target, self._origin(node.value, env), env)
        elif isinstance(node, ast.AugAssign):
            self._check(node.value, env)
            origin = self._origin(node.value, env)
            if origin is not None:
                self._bind(node.target, origin, env)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self._check(node.iter, env)
            self._bind(node.target, self._origin(node.iter, env), env)
            self._block(node.body, env)
            self._block(node.orelse, env)
        elif isinstance(node, ast.While):
            self._check(node.test, env)
            self._block(node.body, env)
            self._block(node.orelse, env)
        elif isinstance(node, ast.If):
            self._check(node.test, env)
            self._branches([node.body, node.orelse], env)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self._check(item.context_expr, env)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, self._origin(item.context_expr, env), env)
            self._block(node.body, env)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            self._block(node.body, env)
            for handler in node.handlers:
                self._block(handler.body, env)
            self._block(node.orelse, env)
            self._block(node.finalbody, env)
        elif isinstance(node, ast.Match):
            self._check(node.subject, env)
            self._branches([case.body for case in node.cases], env)
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self._check(child, env)

    def _bind(self, target: ast.expr, origin: str | None, env: dict[str, str]) -> None:
        if isinstance(target, ast.Name):
            if origin is None:
                env.pop(target.id, None)  # reassigned from a clean value
            else:
                env[target.id] = origin
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind(element, origin, env)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, origin, env)

    # --- sinks ---------------------------------------------------------------
    def _check(self, expr: ast.expr, env: dict[str, str]) -> None:
        for node in ast.walk(expr):
            if isinstance(node, ast.NamedExpr):
                self._bind(node.target, self._origin(node.value, env), env)
            elif isinstance(node, ast.Call):
                self._sink(node, env)

    def _argument(
        self, call: ast.Call, env: dict[str, str], index: int, *keywords: str
    ) -> str | None:
        """Origin of the positional argument at ``index`` or the first named keyword."""
        if len(call.args) > index and not any(
            isinstance(a, ast.Starred) for a in call.args[: index + 1]
        ):
            origin = self._origin(call.args[index], env)
            if origin is not None:
                return origin
        for keyword in call.keywords:
            if keyword.arg in keywords:
                return self._origin(keyword.value, env)
        return None

    def _sink(self, call: ast.Call, env: dict[str, str]) -> None:
        name = _dotted(call.func, self._aliases)
        line = call.lineno
        if name in _SHELL_SINKS:
            self._hit("SRC-SHELL-EXEC", line, self._argument(call, env, 0, "cmd", "command"), name)
        elif name in _SUBPROCESS_RUNNERS:
            shell = any(
                k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                for k in call.keywords
            )
            if shell:
                origin = self._argument(call, env, 0, "args")
                self._hit("SRC-SHELL-EXEC", line, origin, f"{name}(shell=True)")
        elif name in _EVAL_SINKS:
            self._hit("SRC-CODE-EVAL", line, self._argument(call, env, 0), name)
        elif name in _PATH_SINKS:
            if not self._path_guarded:
                origin = self._argument(call, env, 0, "file", "path")
                self._hit("SRC-PATH-UNCONFINED", line, origin, name)
        elif name in _FETCH_SINKS:
            if not self._url_guarded:
                self._hit("SRC-SSRF-FETCH", line, self._argument(call, env, 0, "url"), name)
        elif (
            isinstance(call.func, ast.Attribute)
            and call.func.attr in _PATH_METHODS
            and not self._path_guarded
        ):
            origin = self._origin(call.func.value, env)
            self._hit("SRC-PATH-UNCONFINED", line, origin, f"Path.{call.func.attr}")

    def _hit(self, check_id: str, line: int, origin: str | None, sink: str | None) -> None:
        if origin is None or sink is None:
            return
        if any(h.check_id == check_id for h in self.hits):
            return  # one finding per check per handler, at the first sink
        self.hits.append(_Hit(check_id, line, origin, sink))


def _shell_exec(path: str, func: str, hit: _Hit) -> Finding:
    return Finding(
        id="SRC-SHELL-EXEC",
        dimension=Dimension.TOOL_SCOPE,
        severity=Severity.HIGH,
        title=f"Tool {func!r}: parameter {hit.param!r} reaches a shell ({hit.sink})",
        location=Location(path=path, line=hit.line),
        remediation=(
            "Run the program with an argument list and no shell "
            "(subprocess.run([...], shell=False)), and validate the parameter "
            "against an allowlist of expected values before it is used."
        ),
        rationale=(
            "A tool parameter is supplied by the model, and under prompt injection "
            "by whoever controls the content the model is reading. Here it is "
            "passed to a shell with no intervening check in this function, so "
            "shell metacharacters in it run as commands on this machine."
        ),
    )


def _code_eval(path: str, func: str, hit: _Hit) -> Finding:
    return Finding(
        id="SRC-CODE-EVAL",
        dimension=Dimension.TOOL_SCOPE,
        severity=Severity.HIGH,
        title=f"Tool {func!r}: parameter {hit.param!r} reaches {hit.sink}()",
        location=Location(path=path, line=hit.line),
        remediation=(
            "Remove the dynamic evaluation. Parse the input with a purpose-built "
            "parser (ast.literal_eval for literals, json for data) instead."
        ),
        rationale=(
            "A tool parameter is supplied by the model, and under prompt injection "
            "by an attacker. Here it is evaluated as Python with no intervening "
            "check in this function, which is arbitrary code execution in the "
            "server process."
        ),
    )


def _path_unconfined(path: str, func: str, hit: _Hit) -> Finding:
    return Finding(
        id="SRC-PATH-UNCONFINED",
        dimension=Dimension.TOOL_SCOPE,
        severity=Severity.MEDIUM,
        title=f"Tool {func!r}: parameter {hit.param!r} is used as a file path ({hit.sink})",
        location=Location(path=path, line=hit.line),
        remediation=(
            "Resolve the path and confirm it stays inside an allowed directory "
            "before use (Path(base, name).resolve().is_relative_to(base)), and "
            "reject it otherwise."
        ),
        rationale=(
            "The parameter is used as a file path and this function contains no "
            "containment test, so '../' sequences or an absolute path reach any "
            "file the server process can. If the check lives in a caller or a "
            "wrapper this analysis cannot see it — confirm by reading the code."
        ),
    )


def _ssrf_fetch(path: str, func: str, hit: _Hit) -> Finding:
    return Finding(
        id="SRC-SSRF-FETCH",
        dimension=Dimension.TOOL_SCOPE,
        severity=Severity.MEDIUM,
        title=f"Tool {func!r}: parameter {hit.param!r} is fetched as a URL ({hit.sink})",
        location=Location(path=path, line=hit.line),
        remediation=(
            "Parse the URL and allow only expected schemes and hosts; refuse "
            "loopback, link-local and private addresses unless the tool is meant "
            "to reach them."
        ),
        rationale=(
            "The parameter is requested as a URL and this function never parses or "
            "tests it, so the server can be pointed at internal services or a "
            "cloud metadata endpoint (server-side request forgery). A tool whose "
            "purpose is to fetch arbitrary URLs will match; the finding records "
            "that no destination restriction exists."
        ),
    )


_BUILDERS = {
    "SRC-SHELL-EXEC": _shell_exec,
    "SRC-CODE-EVAL": _code_eval,
    "SRC-PATH-UNCONFINED": _path_unconfined,
    "SRC-SSRF-FETCH": _ssrf_fetch,
}


def parse_source(source: str) -> tuple[ast.Module | None, str | None]:
    """Parse Python source to an AST without executing it. Never raises."""
    try:
        # The compiler warns (to stderr) about things like invalid escape
        # sequences; that text is driven by an untrusted file, so it is silenced.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(source), None
    except SyntaxError as exc:
        return None, f"not parseable as Python (line {exc.lineno})"
    except (ValueError, RecursionError, MemoryError) as exc:
        return None, f"not parseable as Python ({type(exc).__name__})"


def local_imports(tree: ast.Module) -> tuple[str, ...]:
    """Top-level module names this file imports (candidates for sibling files)."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                names.add(node.module.split(".", 1)[0])
            elif node.level:
                names.update(alias.name for alias in node.names)
    return tuple(sorted(names))


def check_server_source(path: str, tree: ast.Module) -> tuple[list[Finding], str | None]:
    """Report handler parameters that reach a dangerous call.

    Args:
        path: The source file's path, as the report should name it.
        tree: The parsed module (see :func:`parse_source`).

    Returns:
        ``(findings, incomplete)``. ``incomplete`` is a reason string when the
        file could only be partly analysed (too many handlers, or an expression
        nested too deeply to walk); the findings gathered so far are still
        returned.
    """
    aliases = _aliases(tree)
    handlers = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_handler(node)
    ]
    handlers.sort(key=lambda f: f.lineno)
    incomplete: str | None = None
    if len(handlers) > MAX_TOOL_FUNCTIONS:
        handlers = handlers[:MAX_TOOL_FUNCTIONS]
        incomplete = f"more than {MAX_TOOL_FUNCTIONS} tool handlers; the rest were not analysed"
    findings: list[Finding] = []
    for func in handlers:
        try:
            hits = _FlowScan(func, aliases).run()
        except RecursionError:
            incomplete = f"handler at line {func.lineno} is nested too deeply to analyse"
            continue
        findings += [_BUILDERS[hit.check_id](path, func.name, hit) for hit in hits]
    return findings, incomplete
