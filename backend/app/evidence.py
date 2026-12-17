"""Compare the same defensive assertions on two snapshots, without importing either."""
from __future__ import annotations
from app import js_lab

import ast
from pathlib import PurePosixPath

from app.examples import DEMO_SQL, SECURITY_TEST
from app.files import files_hash, is_test_file

LAB = "tests/test_securecodeai_sql_inputs.py"


def _api_checks(path, text, original):
    """Conservative scope filter, not a proof of what an arbitrary Python test does.

    A reviewed test must call an imported project API directly. Pure source
    inspection, file-content assertions and tests of unrelated libraries cannot
    provide a positive verdict. Indirect fixture-based calls may be missed.
    """
    if not (path.endswith(".py") and (PurePosixPath(path).name.startswith("test_")
                                     or path.endswith("_test.py"))):
        return set()
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return set()
    modules = set()
    for name in original:
        if not name.endswith(".py") or is_test_file(name):
            continue
        parts = list(PurePosixPath(name[:-3]).parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        if parts:
            modules.add(".".join(parts))
            if parts[0] == "src":
                modules.add(".".join(parts[1:]))
    imports = set()
    for item in ast.walk(tree):
        if isinstance(item, ast.ImportFrom) and item.module and not item.level:
            for alias in item.names:
                if item.module in modules or item.module + "." + alias.name in modules:
                    imports.add(alias.asname or alias.name)
        elif isinstance(item, ast.Import):
            for alias in item.names:
                if alias.name in modules:
                    imports.add(alias.asname or alias.name.split(".")[0])
    checks = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith("test_"):
            continue
        for statement in node.body:
            for call in ast.walk(statement):
                if isinstance(call, ast.Call):
                    fn = call.func
                    while isinstance(fn, ast.Attribute):
                        fn = fn.value
                    if isinstance(fn, ast.Name) and fn.id in imports:
                        checks.add(node.name)
    return checks


def _scope(bundle, original):
    files = bundle["files"]
    if bundle.get("kind") == "llm":
        origin = "ai-reviewed" if bundle.get("reviewed") is True else "ai-unreviewed"
    elif bundle.get("kind") == "reviewed_python":
        origin = "user-reviewed" if bundle.get("reviewed") is True else "user-unreviewed"
    elif (original.get("app.js") == js_lab.SOURCE and files == {js_lab.PATH: js_lab.SECURITY}
          and bundle.get("behavioral") is True):
        return "independent", {js_lab.PATH: {"test_literal_text", "test_arithmetic_only",
                                            "test_host_as_argument", "test_invalid_host"}}
    elif (bundle.get("behavioral") is True and files.get(LAB) == SECURITY_TEST
          and original.get("accounts.py") == DEMO_SQL):
        return "independent", {LAB: {"test_sql_input_cannot_change_query"}}
    else:
        return "policy", {}
    return origin, {path: _api_checks(path, text, original) for path, text in files.items()}


def _case_table(run):
    """Read complete v2 reports, retaining failed, errored and skipped checks."""
    detail = run.get("details", {})
    cases = detail.get("test_cases", [])
    if (detail.get("runner_version") != 2 or detail.get("report_valid") is not True
            or not isinstance(cases, list) or not cases
            or detail.get("collected") != len(cases)):
        return None
    result = {}
    for case in cases:
        if not isinstance(case, dict):
            return None
        key, path = case.get("id"), case.get("file")
        if (not isinstance(key, str) or "::" not in key or key in result
                or case.get("status") not in ("passed", "failed", "error", "skipped")
                or (case.get("status") in ("passed", "failed") and (not isinstance(path, str) or not path))):
            return None
        result[key] = case
    failures = sum(c["status"] == "failed" for c in cases)
    errors = sum(c["status"] == "error" for c in cases)
    skipped = sum(c["status"] == "skipped" for c in cases)
    code = detail.get("pytest_exit")
    if (detail.get("failures") != failures or detail.get("errors") != errors
            or detail.get("skipped") != skipped or run.get("tests_run") != len(cases) - skipped
            or type(code) is not int or code not in ({1, 2} if errors else {1} if failures else {0})
            or run.get("exit_code") != code or detail.get("test_ids") != list(result)
            or run.get("status") != ("failed" if code or len(cases) == skipped else "passed")):
        return None
    return result


def _index(run):
    """Positive behavioral evidence also requires complete execution without skips."""
    result = _case_table(run)
    if result and not any(c["status"] in ("skipped", "error") or c.get("xfail") for c in result.values()):
        return result
    return None


def _counts(run):
    detail = run.get("details", {})
    cases = detail.get("test_cases") or []
    return {"status": run.get("status"), "tests_run": run.get("tests_run", 0),
            "failed": detail.get("failures", 0), "errors": detail.get("errors", 0),
            "skipped": detail.get("skipped", 0),
            "passed": sum(isinstance(c, dict) and c.get("status") == "passed" for c in cases)}


def compare_regressions(baseline, after, *, has_tests=True):
    """Every original passing feature check must still run and pass."""
    result = {"expected": 0, "passed": 0, "broken_ids": [], "missing_ids": [],
              "before": _counts(baseline), "after": _counts(after)}

    def finish(status, message):
        return {**result, "status": status, "message": message}

    if not has_tests:
        return finish("partial", "This project has no original feature tests. Add them to check that existing behavior still works.")
    if baseline.get("status") in {"blocked", "error"}:
        return finish("blocked", "The original feature tests could not run. Check the test environment and try again.")
    first = _case_table(baseline)
    if not first:
        return finish("partial", "The original feature test report is incomplete. Re-run the checks with the current test environment.")
    expected = {key: case for key, case in first.items() if case["status"] == "passed" and not case.get("xfail")}
    result["expected"] = len(expected)
    if not expected:
        return finish("partial", "No original feature test passed. Fix or add feature tests before confirming this proposal.")
    if after.get("status") in {"blocked", "error"}:
        return finish("blocked", "The feature checks could not run on the proposed version.")
    last = _case_table(after)
    if not last:
        return finish("failed" if after.get("status") == "failed" else "partial",
                      "The proposed version did not produce a complete feature test report.")
    result["missing_ids"] = sorted(expected.keys() - last.keys())
    result["broken_ids"] = sorted(key for key, case in expected.items() if key in last and (
        last[key]["status"] != "passed" or last[key]["file"] != case["file"] or last[key].get("xfail")))
    result["passed"] = len(expected) - len(result["missing_ids"]) - len(result["broken_ids"])
    if result["missing_ids"] or result["broken_ids"]:
        n = len(expected) - result["passed"]
        return finish("failed", f"{n} original feature check{'s' if n != 1 else ''} no longer run and pass as before. Review the changed code.")
    if baseline["status"] != "passed" or not _index(baseline):
        return finish("partial", "The previously passing feature checks still pass, but the original test suite had incomplete or failing checks.")
    return finish("passed", f"All {len(expected)} original feature check{'s' if len(expected) != 1 else ''} still run and pass.")


def compare_behavior(bundle, original, baseline, before, after):
    """A positive result describes only observed assertion changes, never full safety."""
    origin, scope = _scope(bundle, original)
    result = {"origin": origin, "count": 0, "matched_ids": [],
              "before": _counts(before), "after": _counts(after),
              "details": {"bundle_id": bundle["id"], "checks_hash": files_hash(bundle["files"]),
                          "baseline": _counts(baseline), "ignored_exceptions": 0,
                          "newly_failing_ids": [], "missing_ids": []}}

    def finish(status, message):
        return {**result, "status": status, "message": message}

    # Record a check that used to pass and now fails even if other checks show
    # a repair. The proposal must pass the complete candidate test run.
    first_all, last_all = _case_table(before), _case_table(after)
    if first_all and last_all:
        result["details"]["missing_ids"] = sorted(first_all.keys() - last_all.keys())
        result["details"]["newly_failing_ids"] = sorted(key for key, case in first_all.items()
            if case["status"] == "passed" and key in last_all and last_all[key]["status"] != "passed")
        if result["details"]["newly_failing_ids"]:
            return finish("failed", "A check that passed on the original now fails or is skipped. The proposal needs another repair.")
        if result["details"]["missing_ids"]:
            return finish("failed", "The proposed version stopped running one or more original checks. Restore the checks before applying it.")
    if after["status"] == "failed":
        return finish("failed", "The proposed version did not pass its test run. Review the failed checks before trying again.")
    for run in (before, after):
        if run["status"] in ("blocked", "error"):
            return finish("blocked", run["message"])
    if origin == "policy":
        return finish("inconclusive", "Only source rules were available. Add reviewed tests that call the application to check behavior.")
    if origin.endswith("-unreviewed"):
        return finish("inconclusive", "Review the test code and its expected outcomes, then validate again.")
    if not any(scope.values()):
        return finish("inconclusive", "No eligible behavior test was found. A test_ function must call an imported project API.")
    if baseline["status"] != "passed":
        return finish("inconclusive", "Original feature tests must exist and pass before a fix can be confirmed.")
    runs = (baseline, before, after)
    if any(r.get("details", {}).get("runner_version") == 1 for r in runs):
        return finish("inconclusive", "Rebuild the Docker test image for version 2 so checks include individual assertion results.")
    base, first, last = map(_index, runs)
    if not base or not first or not last:
        return finish("inconclusive", "The test reports were incomplete or inconsistent. Check for skipped tests, setup errors or duplicate names.")
    if first.keys() != last.keys() or any(first[k]["file"] != last[k]["file"] for k in first):
        return finish("inconclusive", "The two versions ran different tests. Matching checks are required.")
    if any(k not in first or first[k]["file"] != c["file"] or first[k]["status"] != "passed"
           for k, c in base.items()):
        return finish("inconclusive", "The original feature tests did not all pass alongside the added checks.")
    observed = {c["file"] for c in first.values()}
    if not set(bundle["files"]).issubset(observed):
        return finish("inconclusive", "One or more added test files did not run on both versions.")
    for key, case in first.items():
        fn = key.split("::", 1)[1].split("[", 1)[0]
        if case["status"] != "failed" or key in base or fn not in scope.get(case["file"], set()):
            continue
        if case.get("assertion") is not True:
            result["details"]["ignored_exceptions"] += 1
            continue
        if last[key]["status"] == "passed":
            result["matched_ids"].append(key)
    n = result["count"] = len(result["matched_ids"])
    if not n:
        return finish("inconclusive", "No behavior assertion failed before and passed after. An already-passing test or an application error cannot confirm a repair.")
    source = {"independent": "Independent teaching checks", "ai-reviewed": "Human-reviewed AI checks",
              "user-reviewed": "User-provided checks"}[origin]
    ignored = result["details"]["ignored_exceptions"]
    message = f"{source} confirmed {n} assertion change{'s' if n != 1 else ''} from failing to passing. Original feature tests still pass."
    if ignored:
        message += f" Excluded {ignored} non-assertion failure{'s' if ignored != 1 else ''} on the original."
    return finish("confirmed", message)
