"""Built-in source analysis. Source is parsed, never imported or executed.

Python rules use AST nodes and simple local data flow. Other languages use
explicitly labelled lexical heuristics. This is intentionally not a claim of
complete taint analysis, exploitability or full language coverage.
"""
from __future__ import annotations
from app import js_lab

import ast
import os
import re
import shutil
import subprocess
import time
from pathlib import PurePosixPath

from app.shared import make_finding


RULES = {
    "SC-PY-001": ("Interpolated SQL query", "CWE-89", "high",
                  "Bind untrusted values using the database driver's parameter API; never interpolate SQL values."),
    "SC-PY-002": ("Dynamic code execution", "CWE-95", "high",
                  "Replace eval/exec with a constrained parser or explicit operation allowlist. Review intended semantics."),
    "SC-PY-003": ("Shell command execution", "CWE-78", "high",
                  "Pass an argument list with shell=False; validate each argument and allowlist the executable."),
    "SC-PY-004": ("Unsafe object deserialization", "CWE-502", "high",
                  "Do not deserialize untrusted pickle data. Use a validated data format such as JSON."),
    "SC-PY-005": ("Unsafe YAML loader", "CWE-502", "high",
                  "Use yaml.safe_load for untrusted YAML and validate the resulting data schema."),
    "SC-PY-006": ("Hardcoded credential", "CWE-798", "high",
                  "Revoke exposed real credentials and load secrets from a secret manager or environment variable."),
    "SC-PY-007": ("Weak cryptographic hash", "CWE-327", "medium",
                  "Use a suitable modern primitive for the security purpose. Passwords need a password hash, not plain SHA-256."),
    "SC-PY-008": ("TLS certificate verification disabled", "CWE-295", "high",
                  "Enable certificate verification and configure a trusted CA bundle for private certificates."),
    "SC-PY-009": ("Application debug mode enabled", "CWE-489", "medium",
                  "Disable debug mode in deployed applications; keep detailed exceptions out of public responses."),
    "SC-PY-010": ("Potential path traversal", "CWE-22", "high",
                  "Resolve against an allowed base directory and verify containment before accessing a user-supplied path."),
    "SC-PY-011": ("Potential server-side request forgery", "CWE-918", "high",
                  "Validate allowed schemes, destinations and resolved IP addresses; block internal networks and unsafe redirects."),
    "SC-PY-012": ("Insecure random secret generation", "CWE-338", "medium",
                  "Use the secrets module for authentication tokens and cryptographic secrets."),
    "SC-PY-013": ("Insecure temporary filename", "CWE-377", "medium",
                  "Create the temporary file atomically using NamedTemporaryFile or mkstemp and manage its lifetime."),
    "SC-PY-014": ("Assertion used for authorization", "CWE-617", "medium",
                  "Use an explicit authorization check and raise an appropriate error; assertions disappear in optimized Python."),
}


def _qualified(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _qualified(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _segment(text, node):
    return ast.get_source_segment(text, node) or ""


def _offset(text, line, column):
    """AST column offsets are UTF-8 bytes, not Python string character offsets."""
    lines = text.splitlines(keepends=True)
    before = sum(len(item) for item in lines[:line - 1])
    return before + len(lines[line - 1].encode("utf-8")[:column].decode("utf-8"))


def _edit(text, node, replacement, rule_id, description):
    return {"start": _offset(text, node.lineno, node.col_offset),
            "end": _offset(text, node.end_lineno, node.end_col_offset),
            "replacement": replacement, "line": node.lineno,
            "rule_id": rule_id, "description": description}


def _dynamic_sql(value):
    if isinstance(value, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in value.values)
    if isinstance(value, ast.BinOp) and isinstance(value.op, (ast.Add, ast.Mod)):
        # Constant-only SQL concatenation is not input interpolation.
        return not all(isinstance(v, ast.Constant) for v in ast.walk(value)
                       if isinstance(v, (ast.Constant, ast.Name, ast.Call, ast.Attribute, ast.JoinedStr)))
    return isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "format"


def _sqlite_replacement(text, node, value):
    """Only rewrite plainly quoted f-string SQL values, never SQL identifiers."""
    if not isinstance(value, ast.JoinedStr) or len(node.args) != 1 or node.keywords:
        return None
    parts, expressions = [], []
    for part in value.values:
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            parts.append(part.value)
        elif isinstance(part, ast.FormattedValue):
            if part.conversion != -1 or part.format_spec is not None:
                return None
            if not parts:
                return None
            # The marker must be a complete quoted value in a comparison or VALUES list.
            before = parts[-1]
            comparator = re.search(r"(?:=|!=|<>|<=|>=|<|>|\bLIKE|\bGLOB)\s*'$", before, re.I)
            values_slot = re.search(r"\bVALUES\s*\([^)]*'$", "".join(parts), re.I)
            if not (comparator or values_slot):
                return None
            parts[-1] = before[:-1]
            parts.append("\x00")
            expressions.append(_segment(text, part.value))
        else:
            return None
    if not expressions:
        return None
    for i, part in enumerate(parts):
        if part == "\x00":
            if i + 1 >= len(parts) or not parts[i + 1].startswith("'"):
                return None
            parts[i + 1] = parts[i + 1][1:]
    raw_query = "".join(parts)
    if "?" in raw_query or ";" in raw_query.rstrip().rstrip(";") or "--" in raw_query or "/*" in raw_query:
        return None
    if not re.match(r"\s*(SELECT|INSERT|UPDATE|DELETE)\b", raw_query, re.I):
        return None
    query = raw_query.replace("\x00", "?")
    parameters = ", ".join(expressions) + ("," if len(expressions) == 1 else "")
    return f"{_segment(text, node.func)}({query!r}, ({parameters}))"


def _is_literal_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _is_literal_true(node):
    return isinstance(node, ast.Constant) and node.value is True


class PythonAnalyzer(ast.NodeVisitor):
    def __init__(self, path, text):
        self.path, self.text = path, text
        self.findings, self.edits = [], []
        self.aliases = {}
        self.sqlite = set()
        self.apps = set()
        self.strings = {}
        self.tainted = set()
        self._seen = set()

    def _state(self):
        return (dict(self.aliases), set(self.sqlite), set(self.apps), dict(self.strings), set(self.tainted))

    def _restore(self, state):
        self.aliases, self.sqlite, self.apps, self.strings, self.tainted = (
            dict(state[0]), set(state[1]), set(state[2]), dict(state[3]), set(state[4]))

    def _merge(self, states):
        # A safe repair may rely only on facts true on every incoming path.
        aliases = {key: value for key, value in states[0][0].items()
                   if all(state[0].get(key) == value for state in states[1:])}
        sqlite = set.intersection(*(state[1] for state in states))
        apps = set.intersection(*(state[2] for state in states))
        strings = {key: value for key, value in states[0][3].items()
                   if all(key in state[3] and ast.dump(state[3][key]) == ast.dump(value) for state in states[1:])}
        tainted = set.union(*(state[4] for state in states))
        self._restore((aliases, sqlite, apps, strings, tainted))

    def name(self, node):
        raw = _qualified(node)
        head, dot, tail = raw.partition(".")
        return self.aliases.get(head, head) + (dot + tail if dot else "")

    def imported(self, node):
        head = _qualified(node).split(".", 1)[0]
        value = self.aliases.get(head)
        return value is not None and not value.startswith("<local:")

    def add(self, rule, node, description, confidence=.85, automatic=False, evidence=None):
        key = (rule, node.lineno)
        if key in self._seen:
            return
        self._seen.add(key)
        title, cwe, severity, recommendation = RULES[rule]
        self.findings.append(make_finding(
            rule, title, description, cwe, severity, confidence,
            self.path, node.lineno, node.col_offset + 1,
            evidence if evidence is not None else _segment(self.text, node),
            recommendation, "builtin", automatic))

    def visit_Import(self, node):
        for alias in node.names:
            self.aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]

    def visit_ImportFrom(self, node):
        for alias in node.names:
            self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def _input(self, node):
        if isinstance(node, ast.Name) and node.id in self.tainted:
            return True
        for part in ast.walk(node):
            if isinstance(part, ast.Name) and part.id in self.tainted:
                return True
            if isinstance(part, ast.Call) and self.name(part.func) in {"input", "builtins.input"}:
                return True
            name = self.name(part)
            if re.search(r"(?:^|\.)(?:request|req)\.(?:args|form|values|json|query_params|path_params|GET|POST)(?:\.|$)", name):
                return True
        return False

    def _bind(self, target, value):
        if not isinstance(target, ast.Name):
            return
        name = target.id
        call_name = self.name(value.func) if isinstance(value, ast.Call) else ""
        sqlite_cursor = (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                         and value.func.attr == "cursor" and _qualified(value.func.value) in self.sqlite)
        sqlite_alias = isinstance(value, ast.Name) and value.id in self.sqlite
        input_value = self._input(value)
        self.aliases[name] = f"<local:{name}>"
        self.sqlite.discard(name)
        self.apps.discard(name)
        self.strings.pop(name, None)
        self.tainted.discard(name)
        if input_value:
            self.tainted.add(name)
        if _dynamic_sql(value):
            self.strings[name] = value
        if isinstance(value, ast.Call):
            if call_name == "sqlite3.connect" and self.imported(value.func) and len(value.args) < 6 and all(kw.arg not in {None, "factory"} for kw in value.keywords):
                self.sqlite.add(name)
            elif sqlite_cursor:
                self.sqlite.add(name)
            if call_name in {"flask.Flask", "fastapi.FastAPI", "starlette.applications.Starlette"}:
                self.apps.add(name)
        elif sqlite_alias:
            self.sqlite.add(name)

    def _secret(self, target, value, node):
        name = _qualified(target)
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
            name = str(target.slice.value)
        if not re.search(r"(?:^|_)(?:password|passwd|secret|api_key|access_token|auth_token|private_key)(?:$|_)", name, re.I):
            return
        if isinstance(value, ast.Constant) and isinstance(value.value, str) and len(value.value) >= 6:
            literal = value.value.strip()
            if literal.lower() in {"changeme", "change-me", "your_api_key", "your-api-key", "placeholder", "example", "password"} or literal.startswith("${"):
                return
            self.add("SC-PY-006", node, "A credential-like variable contains a literal secret. It may be a test fixture; confirm before deployment.", .8,
                     evidence=f"{name} = [redacted literal]")

    def visit_Assign(self, node):
        self.visit(node.value)
        for target in node.targets:
            self._secret(target, node.value, node)
            if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute) and target.value.attr == "config" and _qualified(target.value.value) in self.apps:
                if isinstance(target.slice, ast.Constant) and target.slice.value == "DEBUG" and _is_literal_true(node.value):
                    self.add("SC-PY-009", node, "The application configuration enables debug mode.", .95, True)
                    self.edits.append(_edit(self.text, node.value, "False", "SC-PY-009", "Disable application debug mode."))
            if isinstance(target, ast.Name) and re.search(r"token|secret|password|nonce", target.id, re.I):
                if any(isinstance(p, ast.Call) and self.name(p.func).startswith("random.") for p in ast.walk(node.value)):
                    self.add("SC-PY-012", node, "The random module is deterministic and unsuitable for authentication or cryptographic secrets.", .8)
            self._bind(target, node.value)

    def visit_AnnAssign(self, node):
        if node.value:
            self.visit(node.value)
            self._secret(node.target, node.value, node)
            self._bind(node.target, node.value)

    def _function(self, node):
        # Analyze decorators/defaults in the containing scope, body in a new scope.
        for dec in node.decorator_list:
            self.visit(dec)
        for default in node.args.defaults + [x for x in node.args.kw_defaults if x is not None]:
            self.visit(default)
        old = (self.aliases, self.sqlite, self.apps, self.strings, self.tainted)
        self.aliases = dict(self.aliases)
        self.sqlite, self.apps, self.strings, self.tainted = set(), set(), {}, set()
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            self.aliases[arg.arg] = f"<local:{arg.arg}>"
        if node.args.vararg:
            self.aliases[node.args.vararg.arg] = f"<local:{node.args.vararg.arg}>"
        if node.args.kwarg:
            self.aliases[node.args.kwarg.arg] = f"<local:{node.args.kwarg.arg}>"
        for item in node.body:
            self.visit(item)
        self.aliases, self.sqlite, self.apps, self.strings, self.tainted = old

    visit_FunctionDef = _function
    visit_AsyncFunctionDef = _function

    def visit_ClassDef(self, node):
        old = (self.aliases, self.sqlite, self.apps, self.strings, self.tainted)
        self.aliases = dict(self.aliases)
        self.sqlite, self.apps, self.strings, self.tainted = set(), set(), {}, set()
        for item in node.body:
            self.visit(item)
        self.aliases, self.sqlite, self.apps, self.strings, self.tainted = old

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars:
                self._bind(item.optional_vars, item.context_expr)
        for item in node.body:
            self.visit(item)

    visit_AsyncWith = visit_With

    def visit_If(self, node):
        self.visit(node.test)
        before = self._state()
        for item in node.body:
            self.visit(item)
        yes = self._state()
        self._restore(before)
        for item in node.orelse:
            self.visit(item)
        self._merge([yes, self._state()])

    def visit_For(self, node):
        self.visit(node.iter)
        before = self._state()
        if isinstance(node.target, ast.Name):
            self._bind(node.target, ast.Constant(value=None))
        for item in node.body:
            self.visit(item)
        self._merge([before, self._state()])
        for item in node.orelse:
            self.visit(item)

    visit_AsyncFor = visit_For

    def visit_While(self, node):
        self.visit(node.test)
        before = self._state()
        for item in node.body:
            self.visit(item)
        self._merge([before, self._state()])
        for item in node.orelse:
            self.visit(item)

    def visit_Try(self, node):
        before = self._state()
        for item in node.body + node.orelse:
            self.visit(item)
        branches = [self._state(), before]
        for handler in node.handlers:
            self._restore(before)
            # The failing statement may have changed local state. Avoid dialect
            # or application provenance assumptions inside an exception handler.
            self.sqlite, self.apps, self.strings = set(), set(), {}
            for item in handler.body:
                self.visit(item)
            branches.append(self._state())
        self._merge(branches)
        for item in node.finalbody:
            self.visit(item)

    visit_TryStar = visit_Try

    def visit_Match(self, node):
        self.visit(node.subject)
        before = self._state()
        branches = [before]
        for case in node.cases:
            self._restore(before)
            if case.guard:
                self.visit(case.guard)
            for item in case.body:
                self.visit(item)
            branches.append(self._state())
        self._merge(branches)

    def visit_Assert(self, node):
        if re.search(r"admin|authorized|authenticated|permission|is_staff|is_superuser", _segment(self.text, node.test), re.I):
            self.add("SC-PY-014", node, "A security-related assertion can be removed by Python optimization. Use an explicit control-flow check.", .75)
        self.generic_visit(node)

    def visit_Call(self, node):
        name = self.name(node.func)
        raw_name = _qualified(node.func)
        kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany", "executescript", "raw"} and node.args:
            value = self.strings.get(node.args[0].id, node.args[0]) if isinstance(node.args[0], ast.Name) else node.args[0]
            if _dynamic_sql(value):
                receiver = _qualified(node.func.value)
                replacement = None
                if node.func.attr == "execute" and receiver in self.sqlite and value is node.args[0]:
                    replacement = _sqlite_replacement(self.text, node, value)
                self.add("SC-PY-001", node,
                         "The SQL statement contains formatted or concatenated values before it reaches the database. If a value is untrusted it can alter query structure.",
                         .92 if receiver in self.sqlite else .82, replacement is not None)
                if replacement:
                    self.edits.append(_edit(self.text, node, replacement, "SC-PY-001", "Bind SQLite query values using ? placeholders and a parameter tuple."))
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self.add("SC-PY-002", node, "Executing a string as Python code is unsafe when the string can be influenced by an untrusted source.", .95)
        if name in {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"} or (name in {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"} and _is_literal_true(kwargs.get("shell"))):
            self.add("SC-PY-003", node, "A command is interpreted by a shell. Untrusted string fragments can become shell syntax; inspect input flow.", .9)
        if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "shelve.open", "marshal.loads"}:
            self.add("SC-PY-004", node, "This loader can instantiate or interpret unsafe serialized objects. Do not accept attacker-controlled serialized data.", .9)
        if name == "yaml.load":
            loader = kwargs.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or self.name(loader) not in {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"}:
                module_qualified = isinstance(node.func, ast.Attribute) and self.name(node.func.value) == "yaml" and self.imported(node.func)
                simple = module_qualified and len(node.args) == 1 and all(kw.arg == "Loader" for kw in node.keywords)
                self.add("SC-PY-005", node, "yaml.load uses an unsafe or unspecified loader. Safe loading avoids arbitrary Python object construction.", .95, simple)
                if simple:
                    replacement = f"{_segment(self.text, node.func.value)}.safe_load({_segment(self.text, node.args[0])})"
                    self.edits.append(_edit(self.text, node, replacement, "SC-PY-005", "Replace yaml.load with yaml.safe_load and remove the unsafe Loader argument."))
        if name in {"hashlib.md5", "hashlib.sha1", "Crypto.Hash.MD5.new", "Crypto.Hash.SHA1.new"} or (name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant) and str(node.args[0].value).lower() in {"md5", "sha1"}):
            if not _is_literal_false(kwargs.get("usedforsecurity")):
                self.add("SC-PY-007", node, "MD5/SHA-1 are unsuitable for collision-resistant security decisions. Non-security checksums may be intentional.", .7)
        http_call = name.startswith(("requests.", "httpx."))
        if http_call and _is_literal_false(kwargs.get("verify")):
            automatic = self.imported(node.func)
            self.add("SC-PY-008", node, "Disabling TLS verification permits an attacker to impersonate the remote endpoint.", .98, automatic)
            if automatic:
                self.edits.append(_edit(self.text, kwargs["verify"], "True", "SC-PY-008", "Enable TLS certificate verification."))
        if name == "ssl._create_unverified_context":
            self.add("SC-PY-008", node, "This SSL context intentionally disables certificate verification.", .98)
        app_call = name in {"flask.Flask", "fastapi.FastAPI", "starlette.applications.Starlette"} or (isinstance(node.func, ast.Attribute) and node.func.attr == "run" and _qualified(node.func.value) in self.apps)
        if app_call and _is_literal_true(kwargs.get("debug")):
            self.add("SC-PY-009", node, "Debug mode can expose stack traces, application data or interactive debugging in a deployed service.", .95, True)
            self.edits.append(_edit(self.text, kwargs["debug"], "False", "SC-PY-009", "Disable application debug mode."))
        if name in {"open", "builtins.open", "os.open", "flask.send_file"} and node.args and self._input(node.args[0]):
            self.add("SC-PY-010", node, "A request-derived path reaches a file operation without a recognized containment check. This local data-flow heuristic needs review.", .75)
        if http_call and node.args and self._input(node.args[0]):
            self.add("SC-PY-011", node, "A request-derived value is used as a remote destination without a recognized destination allowlist.", .75)
        if name == "tempfile.mktemp":
            self.add("SC-PY-013", node, "mktemp only chooses a name; another process can create that path before the application opens it.", .95)
        self.generic_visit(node)


def analyze_python(path, text):
    tree = ast.parse(text, filename=path)
    analyzer = PythonAnalyzer(path, text)
    analyzer.visit(tree)
    return analyzer


def _strip_comments(text):
    """Preserve lines and quoted strings while masking C-family comments."""
    pattern = re.compile(r'''("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*[\s\S]*?\*/''')
    return pattern.sub(lambda m: m.group(1) if m.group(1) else re.sub(r"[^\n]", " ", m.group()), text)


def _lexical_findings(path, text):
    ext = PurePosixPath(path).suffix.lower()
    clean = _strip_comments(text)
    patterns = []
    if ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}:
        patterns = [
            ("SC-JS-001", r"\beval\s*\(|\bnew\s+Function\s*\(", "Dynamic JavaScript execution", "CWE-95", "high", "Use a constrained parser or an explicit operation allowlist."),
            ("SC-JS-002", r"\b(?:innerHTML|outerHTML)\s*=\s*(?!['\"])", "Potential HTML injection", "CWE-79", "high", "Use textContent for text; sanitize intentionally allowed HTML with a maintained sanitizer."),
            ("SC-JS-003", r"\brejectUnauthorized\s*:\s*false\b", "TLS verification disabled", "CWE-295", "high", "Enable TLS verification and configure the correct trusted certificate authority."),
            ("SC-JS-004", r"\.query\s*\(\s*`[^`]*\$\{", "Interpolated SQL query", "CWE-89", "high", "Bind SQL values through the database driver's parameter API."),
            ("SC-JS-005", r"\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]", "Weak cryptographic hash", "CWE-327", "medium", "Choose a modern primitive appropriate to the security purpose."),
            ("SC-JS-006", r"\b(?:child_process\.)?exec\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"\n]*['\"]\s*\+|[A-Za-z_$][\w$]*(?:\s*[+,)]))", "Potential shell command injection", "CWE-78", "high", "Use execFile/spawn with a fixed executable and argument list; validate arguments."),
        ]
    elif ext == ".java":
        patterns = [
            ("SC-JAVA-001", r"\.(?:executeQuery|executeUpdate|execute)\s*\(\s*\"[^\"\n]*\"\s*\+", "Concatenated SQL query", "CWE-89", "high", "Use PreparedStatement with bound values."),
            ("SC-JAVA-002", r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(", "Potential command injection", "CWE-78", "high", "Use a fixed command and validated arguments; review all untrusted input paths."),
            ("SC-JAVA-003", r"\bObjectInputStream\s*\(", "Unsafe object deserialization", "CWE-502", "high", "Avoid deserializing untrusted native objects; use validated data schemas."),
            ("SC-JAVA-004", r"MessageDigest\s*\.\s*getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"", "Weak cryptographic hash", "CWE-327", "medium", "Choose a modern primitive suitable for the security purpose."),
        ]
    elif ext in {".c", ".h", ".cpp", ".cc", ".hpp"}:
        patterns = [
            ("SC-C-001", r"\b(?:gets|strcpy|strcat|sprintf)\s*\(", "Unbounded buffer operation", "CWE-120", "high", "Use bounded operations and prove destination capacity, including the null terminator."),
            ("SC-C-002", r"\bprintf\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)", "Potential format-string injection", "CWE-134", "high", "Use a constant format string such as printf(\"%s\", value)."),
            ("SC-C-003", r"\bsystem\s*\(", "Potential shell command injection", "CWE-78", "high", "Avoid shell interpretation; use a fixed executable with validated arguments."),
        ]
    findings = []
    for rule, pattern, title, cwe, severity, recommendation in patterns:
        for match in re.finditer(pattern, clean, re.I if rule.startswith("SC-JAVA") else 0):
            line = clean.count("\n", 0, match.start()) + 1
            source_line = text.splitlines()[line - 1]
            findings.append(make_finding(rule, title,
                "Lexical heuristic match; data flow, escaping and framework semantics are not proven. Review this candidate before treating it as confirmed.",
                cwe, severity, .65, path, line, match.start() - clean.rfind("\n", 0, match.start()), source_line,
                recommendation, "builtin", path == "app.js" and text == js_lab.SOURCE))
    return findings


def validate_syntax(files):
    results = []
    node = shutil.which("node")
    for path, text in sorted(files.items()):
        ext = PurePosixPath(path).suffix.lower()
        if ext == ".py":
            try:
                tree = ast.parse(text, filename=path)
                compile(tree, path, "exec", dont_inherit=True)
                results.append({"file": path, "status": "passed", "message": "Python parsed and compiled successfully; source was not executed.", "line": None})
            except (SyntaxError, ValueError, RecursionError) as exc:
                results.append({"file": path, "status": "failed", "message": str(exc), "line": getattr(exc, "lineno", None)})
        elif ext in {".js", ".mjs", ".cjs"} and node:
            try:
                completed = subprocess.run([node, "--check", "--input-type=" + ("commonjs" if ext == ".cjs" else "module")],
                                           input=text, capture_output=True, text=True, timeout=5, check=False,
                                           env={key: value for key, value in os.environ.items() if key not in {"NODE_OPTIONS", "NODE_PATH"}})
                results.append({"file": path, "status": "passed" if completed.returncode == 0 else "failed",
                                "message": "Node syntax check passed; source was not executed." if completed.returncode == 0 else completed.stderr[:2000], "line": None})
            except (OSError, subprocess.TimeoutExpired) as exc:
                results.append({"file": path, "status": "skipped", "message": "JavaScript syntax check unavailable: " + type(exc).__name__, "line": None})
        elif ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".c", ".h", ".cpp", ".cc", ".hpp"}:
            results.append({"file": path, "status": "skipped", "message": "No language-specific parser is configured for this file; lexical analysis cannot validate syntax.", "line": None})
    return results


def scan(files):
    start = time.monotonic()
    findings, counts, unsupported = [], {"python_ast": 0, "lexical": 0, "parse_failed": 0}, []
    syntax = validate_syntax(files)
    failed = {item["file"] for item in syntax if item["status"] == "failed"}
    for path, text in sorted(files.items()):
        ext = PurePosixPath(path).suffix.lower()
        if ext == ".py":
            if path in failed:
                counts["parse_failed"] += 1
                continue
            try:
                analyzer = analyze_python(path, text)
                findings.extend(analyzer.findings)
                counts["python_ast"] += 1
            except (SyntaxError, ValueError, RecursionError):
                counts["parse_failed"] += 1
        elif ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".c", ".h", ".cpp", ".cc", ".hpp"}:
            findings.extend(_lexical_findings(path, text))
            counts["lexical"] += 1
        else:
            unsupported.append(path)
    findings.sort(key=lambda x: (-x["risk_score"], x["file"], x["line"], x["rule_id"]))
    return {"findings": findings, "syntax": syntax,
            "coverage": {**counts, "files_total": len(files), "unsupported_files": unsupported,
                         "limitations": ["Python uses local AST heuristics, not complete interprocedural taint analysis.",
                                         "JavaScript/TypeScript/Java/C/C++ detection uses lexical candidates and can have false positives/negatives.",
                                         "No findings does not prove a program is secure."]},
            "duration_ms": round((time.monotonic() - start) * 1000, 2)}
