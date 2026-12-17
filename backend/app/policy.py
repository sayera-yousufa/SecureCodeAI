"""Generate reviewable source-policy tests without importing submitted code."""
from __future__ import annotations
from app import js_lab

import ast
import json

from app.examples import DEMO_SQL, SECURITY_TEST


def generate_local_tests(files, findings):
    if files.get("app.js") == js_lab.SOURCE:
        return {"files": {js_lab.PATH: js_lab.SECURITY}, "kind": "static_policy", "behavioral": True,
                "provider": "local", "model": "javascript-lab",
                "explanation": "Node.js checks plain text, arithmetic and host handling. A test double records process calls without sending a ping."}
    if not any(p.endswith(".py") for p in files):
        return {"files": {}, "kind": "static_policy", "behavioral": False,
                "provider": "local", "model": "source-only",
                "explanation": "No automatic runtime tests for this project. Only source checks are available."}
    targets = sorted({f["file"] for f in findings if f.get("file") in files and f["file"].endswith(".py")})
    if not targets:
        targets = sorted(p for p in files if p.endswith(".py") and "/tests/" not in "/" + p)[:50]
    test_source = '''"""Generated source-policy tests. These do not establish runtime safety."""
import ast
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
TARGETS = TARGET_LIST


@pytest.mark.parametrize("path", TARGETS)
def test_python_source_parses(path):
    ast.parse((ROOT / path).read_text(encoding="utf-8"))


@pytest.mark.parametrize("path", TARGETS)
def test_no_explicitly_disabled_tls(path):
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    bad = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
           for k in n.keywords if k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False]
    assert not bad, f"TLS verification disabled at {path}:{bad}"


@pytest.mark.parametrize("path", TARGETS)
def test_no_dynamic_sql_fstrings(path):
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    bad = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
           and isinstance(n.func, ast.Attribute) and n.func.attr in {"execute", "executemany"}
           and n.args and isinstance(n.args[0], ast.JoinedStr)]
    assert not bad, f"Interpolated SQL at {path}:{bad}"
'''.replace("TARGET_LIST", repr(targets))
    out = {"tests/test_securecodeai_policy.py": test_source}
    # We only emit executable behavioral probes for a known, exact teaching fixture.
    # Generic projects get provider-generated tests or transparent static policies.
    if files.get("accounts.py") == DEMO_SQL:
        out["tests/test_securecodeai_sql_inputs.py"] = SECURITY_TEST
    explanation = "Generated Python syntax, TLS and SQL source-policy tests. Source-policy checks are not independent behavioral proof."
    if len(out) > 1:
        explanation += " Added four behavior-based SQLite attack-input checks for the bundled lab API."
    return {"files": out, "explanation": explanation, "kind": "static_policy", "behavioral": len(out) > 1,
            "provider": "local", "model": "deterministic-test-templates"}


def source_policy_checks(files):
    """Safe host-side syntax examination; source is parsed, never imported."""
    checks = []
    for path, content in files.items():
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(content, filename=path)
            tls = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
                   for k in n.keywords if k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False]
            sql = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
                   and isinstance(n.func, ast.Attribute) and n.func.attr in {"execute", "executemany"}
                   and n.args and isinstance(n.args[0], ast.JoinedStr)]
            checks.append({"file": path, "status": "passed" if not tls and not sql else "failed", "tls_lines": tls, "dynamic_sql_lines": sql})
        except (SyntaxError, ValueError, RecursionError) as exc:
            checks.append({"file": path, "status": "failed", "message": str(exc)[:200]})
    return checks
