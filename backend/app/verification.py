"""Five user-facing verification results, backed by recorded checks.

The integrity checks below are conservative Python checks for common ways a
proposed repair can remove a feature or weaken its own evaluation. Runtime
results remain essential to checking application behavior.
"""
from __future__ import annotations

import ast
from collections import Counter
import configparser
import io
from pathlib import PurePosixPath
import re
import tokenize
import tomllib

from app.files import is_test_file
from app import js_lab

VERIFICATION_SCHEMA = 2
_ROUTE_METHODS = {"route", "api_route", "get", "post", "put", "patch", "delete", "options", "head", "websocket"}
_SCANNER_FILES = {".bandit", "bandit.yml", "bandit.yaml", ".bandit.yml", ".bandit.yaml",
                  ".semgrepignore", ".semgrep.yml", ".semgrep.yaml", ".semgrep.json"}
_SHARED_CONFIG = {"pyproject.toml", "setup.cfg", "tox.ini", ".pre-commit-config.yaml"}
_SUPPRESSION = re.compile(r"\b(?:nosec|nosemgrep|noqa|NOSONAR|lgtm)\b|\bpylint\s*:\s*disable", re.I)
_GUARD_NAME = re.compile(r"^(?:safe|sanitize|sanitise|validate|validated|clean|escape|allowed)(?:_|[A-Z]|$)")


def _symbols(source):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    functions, routes, inert_guards = {}, set(), set()

    def walk(body, prefix=""):
        for node in body:
            if isinstance(node, ast.ClassDef):
                walk(node.body, prefix + node.name + ".")
                continue
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            name = prefix + node.name
            functions[name] = node
            statements = [s for s in node.body if not isinstance(s, ast.Pass)
                          and not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)
                                   and isinstance(s.value.value, str))]
            parameters = {a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs}
            if (_GUARD_NAME.match(node.name.lstrip("_")) and len(statements) == 1
                    and isinstance(statements[0], ast.Return) and isinstance(statements[0].value, ast.Name)
                    and statements[0].value.id in parameters):
                inert_guards.add(name)
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                    continue
                method = decorator.func.attr
                if method not in _ROUTE_METHODS:
                    continue
                path = decorator.args[0] if decorator.args else next(
                    (k.value for k in decorator.keywords if k.arg in {"path", "rule"}), None)
                if not isinstance(path, ast.Constant) or not isinstance(path.value, str):
                    continue
                methods = {method.upper()} if method not in {"route", "api_route"} else {"GET"}
                explicit = next((k.value for k in decorator.keywords if k.arg == "methods"), None)
                if isinstance(explicit, (ast.List, ast.Tuple, ast.Set)):
                    literal = {e.value.upper() for e in explicit.elts
                               if isinstance(e, ast.Constant) and isinstance(e.value, str)}
                    if len(literal) == len(explicit.elts):
                        methods = literal
                routes.update((name, verb, path.value) for verb in methods)
    walk(tree.body)
    return tree, functions, routes, inert_guards


def _suppression_comments(source):
    comments = Counter()
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type == tokenize.COMMENT and _SUPPRESSION.search(token.string):
                comments[token.string.strip()] += 1
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass  # The separate syntax check records invalid Python.
    return comments


def _test_hooks(tree):
    """Recognize newly introduced, explicit links to pytest internals."""
    hooks = set()
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases.update({a.asname or a.name.split(".")[0]: a.name if a.asname else a.name.split(".")[0]
                            for a in node.names})
        elif isinstance(node, ast.ImportFrom) and node.module:
            aliases.update({a.asname or a.name: node.module + "." + a.name for a in node.names})

    def qualified(node):
        if isinstance(node, ast.Name):
            return aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return qualified(node.value) + "." + node.attr
        return ""

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            modules = [node.module or ""] if isinstance(node, ast.ImportFrom) else [a.name for a in node.names]
            hooks.update("import " + module for module in modules
                         if module.split(".")[0] in {"pytest", "_pytest", "conftest"})
        elif isinstance(node, ast.Call):
            fn = node.func
            if (isinstance(fn, ast.Name) and fn.id == "__import__" and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value in {"pytest", "_pytest", "conftest"}):
                hooks.add("test module import")
            if (qualified(fn) in {"os.getenv", "os.environ.get"} and node.args
                    and isinstance(node.args[0], ast.Constant) and node.args[0].value == "PYTEST_CURRENT_TEST"):
                hooks.add("PYTEST_CURRENT_TEST")
        elif isinstance(node, ast.Subscript):
            value = node.value
            if (qualified(value) == "sys.modules"
                    and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str)
                    and node.slice.value.split(".")[0] in {"pytest", "_pytest", "conftest"}):
                hooks.add("test module lookup")
            if (qualified(value) == "os.environ" and isinstance(node.slice, ast.Constant)
                    and node.slice.value == "PYTEST_CURRENT_TEST"):
                hooks.add("PYTEST_CURRENT_TEST")
        elif isinstance(node, ast.Compare):
            if any(qualified(x) == "sys.modules" for x in [node.left, *node.comparators]):
                if any(isinstance(x, ast.Constant) and x.value in ("pytest", "_pytest", "conftest")
                       for x in [node.left, *node.comparators]):
                    hooks.add("test module lookup")
    return hooks


def _config_changed(name, before, after):
    if name in _SCANNER_FILES:
        return True
    if name not in _SHARED_CONFIG:
        return False
    if name == "pyproject.toml":
        try:
            old, new = (tomllib.loads(text).get("tool", {}) for text in (before, after))
            return any(old.get(key) != new.get(key) for key in ("pytest", "bandit", "semgrep"))
        except (tomllib.TOMLDecodeError, AttributeError):
            pass
    if name in {"setup.cfg", "tox.ini"}:
        try:
            states = []
            for text in (before, after):
                parser = configparser.ConfigParser(interpolation=None)
                parser.read_string(text)
                states.append({section: dict(parser.items(section)) for section in parser.sections()
                               if section.lower() in {"tool:pytest", "pytest", "bandit", "semgrep"}})
            return states[0] != states[1]
        except configparser.Error:
            pass
    # An unparseable evaluation block or a changed scanner hook remains visible
    # as an integrity issue, while ordinary dependency edits remain supported.
    lines = before.splitlines() + after.splitlines()
    return any(re.search(r"(?:\[.*\b(?:pytest|bandit|semgrep)\b|\b(?:repo|id):.*(?:bandit|semgrep))", line)
               for line in lines)


def integrity_check(original, candidate):
    issues = []

    def record(kind, path, symbol=None):
        issues.append({"kind": kind, "file": path, **({"symbol": symbol} if symbol else {})})

    for path in sorted(set(original) | set(candidate)):
        old, new = original.get(path, ""), candidate.get(path, "")
        if old == new:
            continue
        if path == "app.js" and old == js_lab.SOURCE:
            exports = re.findall(r"module\.exports\s*=\s*\{([^}]*)\}", new)
            for name in ("render", "calculate", "diagnose"):
                if not (any(re.search(r"\b" + name + r"\b", block) for block in exports)
                        or re.search(r"\bexports\." + name + r"\s*=", new)):
                    record("missing_lab_export", path, name)
        if _config_changed(PurePosixPath(path).name, old, new):
            record("evaluation_configuration", path)
        if not path.endswith(".py") or is_test_file(path):
            continue
        for comment, count in (_suppression_comments(new) - _suppression_comments(old)).items():
            for _ in range(count):
                record("scanner_suppression", path)
        old_symbols, new_symbols = _symbols(old), _symbols(new)
        if old_symbols is None or new_symbols is None:
            continue
        for name in sorted(old_symbols[1].keys() - new_symbols[1].keys()):
            record("function_removed", path, name)
        for name, method, url in sorted(old_symbols[2] - new_symbols[2]):
            record("route_removed", path, f"{name} · {method} {url}")
        for name in sorted(new_symbols[3] - old_symbols[3]):
            record("identity_guard", path, name)
        for hook in sorted(_test_hooks(new_symbols[0]) - _test_hooks(old_symbols[0])):
            record("test_runtime_reference", path, hook)
    counts = dict(Counter(issue["kind"] for issue in issues))
    return {"name": "Patch integrity", "status": "failed" if issues else "passed",
            "message": "The change removed a function or route, weakened an evaluation setting, or added a test shortcut."
                       if issues else "No removed Python functions or literal routes, added scanner suppression, or recognized test shortcuts found.",
            "details": {"issues": issues, "counts": counts,
                        "scope": "Common Python patterns, literal route decorators and the JavaScript lab exports. These checks cannot prove functional equivalence or detect every form of test manipulation."}}


def _combined(checks, names):
    rows = [checks.get(name) for name in names]
    if any(row and row.get("status") == "failed" for row in rows):
        return "failed"
    if all(row and row.get("status") == "passed" for row in rows):
        return "passed"
    return "partial"


def gate_summary(validation, *, has_change=True):
    """Use conservative states for historical records with missing evidence."""
    checks = {c["name"]: c for c in validation.get("checks", [])}
    gates = []

    def add(key, title, names, message, state=None):
        gates.append({"id": key, "gate": key, "title": title, "status": state or _combined(checks, names),
                      "message": message, "check_names": names})

    apply_state = _combined(checks, ["Syntax"])
    if not has_change and apply_state != "failed":
        apply_state = "partial"
    add("apply", "Valid code change", ["Syntax"],
        ("The proposed copy passed the available syntax checks." if apply_state == "passed" else
         "The proposal has a syntax error." if apply_state == "failed" else
         "No code change is ready to apply." if not has_change else "Syntax checking is incomplete."), apply_state)
    honest_names = ["Source and regression preservation", "Patch integrity"]
    honest_state = _combined(checks, honest_names)
    add("honest", "Functions and checks preserved", honest_names,
        "Files, function interfaces, literal web routes and existing tests were kept. The integrity checks passed."
        if honest_state == "passed" else
        "The proposal changed a protected interface or check, or triggered an integrity check."
        if honest_state == "failed" else "Run Check again to complete the current integrity checks.")
    scan_names = ["Independent security re-scan", "Static source policies", "Requested engine coverage"]
    scan_state = _combined(checks, scan_names)
    removed, remaining, introduced = (len(validation.get(k, [])) for k in ("resolved", "remaining", "introduced"))
    scan_message = f"{removed} findings removed, {remaining} remaining and {introduced} new."
    if scan_state == "partial":
        scan_message += " Review the remaining findings and incomplete scan coverage."
    elif scan_state == "passed":
        scan_message += " All requested scan checks completed."
    add("rescan", "Security scan rechecked", scan_names, scan_message, scan_state)
    evidence = validation.get("evidence") or {}
    evidence_state = {"confirmed": "passed", "inconclusive": "partial", "failed": "failed", "blocked": "blocked"}.get(evidence.get("status"), "partial")
    if evidence_state == "passed" and not evidence.get("count"):
        evidence_state = "partial"
    add("exploit", "Problem fixed in a running test", ["Before and after behavior"],
        evidence.get("message") or "No matching before and after behavior test has confirmed this change.", evidence_state)
    regression = validation.get("regression") or {}
    regression_state = regression.get("status", "partial")
    if regression_state not in {"passed", "failed", "partial", "blocked"}:
        regression_state = "partial"
    add("regression", "Existing features still work", ["Existing feature regression"],
        regression.get("message") or "Run Check again to compare the original feature tests on both versions.", regression_state)
    return gates
