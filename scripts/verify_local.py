#!/usr/bin/env python3
"""Verify the installed adapters using bundled teaching fixtures only.

This command neither opens the project database nor changes saved projects.
Source is parsed by scanners; execution is available only through --docker.
No LLM provider or online dependency advisory service is called.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def add_check(report, name, status, message, **details):
    report["checks"].append({"name": name, "status": status,
                             "message": message, "details": details})
    print(f"{status:4}  {name}: {message}", flush=True)


def scan_check(report, name, result, *, expected_cwes=(), expect_clean=False):
    """Check completed evidence, not just an empty findings array."""
    findings = result.get("findings", [])
    observed = sorted({str(f.get("cwe", "")) for f in findings})
    missing = sorted(set(expected_cwes) - set(observed))
    details = {"scanner_status": result.get("status"), "findings": len(findings),
               "observed_cwes": observed, "missing_expected_cwes": missing,
               "duration_ms": result.get("duration_ms", 0)}
    for key in ("backend", "transport", "exit_code", "timed_out", "truncated", "output_incomplete", "timeout_seconds", "files_scanned", "files_submitted"):
        if key in result.get("details", {}):
            details[key] = result["details"][key]
    completed = result.get("status") == "completed"
    passed = completed and not missing and not (expect_clean and findings)
    if not completed:
        message = str(result.get("message", "Scanner did not complete."))
    elif missing:
        message = "Scan completed but missed expected fixture detections: " + ", ".join(missing)
    elif expect_clean and findings:
        message = f"Scan completed but still reported {len(findings)} findings in the repaired fixture."
    else:
        message = f"Completed with {len(findings)} findings."
    add_check(report, name, "PASS" if passed else "FAIL", message, **details)
    cleanup = result.get("details", {})
    # Cleanup is operational evidence; it must not overwrite a scanner result.
    deferred = (cleanup.get("workspace_cleanup_deferred") or cleanup.get("cleanup_deferred")
                or cleanup.get("log_cleanup_deferred")
                or isinstance(cleanup.get("cleanup"), dict) and cleanup["cleanup"].get("status") == "deferred")
    if deferred:
        add_check(report, name + " cleanup", "WARN",
                  "Temporary cleanup was deferred; scan status above is unchanged.")
    return passed


def runtime_checks(report, baseline, candidate):
    """Require observed test execution and preservation of original test IDs."""
    baseline_details = baseline.get("details", {})
    candidate_details = candidate.get("details", {})
    before_ids = set(baseline_details.get("test_ids", []))
    after_ids = set(candidate_details.get("test_ids", []))
    missing = sorted(before_ids - after_ids)
    expected_modules = {"test_accounts", "test_securecodeai_policy", "test_securecodeai_sql_inputs"}
    observed_modules = {part for test_id in after_ids
                        for part in test_id.split("::", 1)[0].split(".")}
    missing_modules = sorted(expected_modules - observed_modules)
    for name, result, expected in (("Docker original regression baseline", baseline, 3),
                                   ("Docker repaired + security tests", candidate, 10)):
        details = result.get("details", {})
        passed = (result.get("status") == "passed" and result.get("tests_run") == expected
                  and details.get("executed") is True and details.get("report_valid") is True
                  and not details.get("skipped", 0) and bool(details.get("test_ids")))
        add_check(report, name, "PASS" if passed else "FAIL",
                  f"Status {result.get('status', 'unknown')}; {result.get('tests_run', 0)} tests; expected {expected}."
                  + (" " + str(result.get("message", "")) if not passed else ""),
                  tests_run=result.get("tests_run", 0), expected=expected,
                  skipped=details.get("skipped", 0), exit_code=result.get("exit_code"))
    preserved = bool(before_ids) and not missing and not missing_modules
    add_check(report, "Docker test coverage", "PASS" if preserved else "FAIL",
              "Original regressions and generated security modules observed." if preserved else
              "Original regressions or generated security tests were not all observed.",
              missing_original_tests=missing, missing_modules=missing_modules)


def write_report(report, output):
    report["status"] = "failed" if any(c["status"] == "FAIL" for c in report["checks"]) else "passed"
    if output:
        path = Path(output).expanduser().resolve()
        # Refuse to overwrite application source or a saved project database.
        if path.suffix.lower() != ".json":
            add_check(report, "JSON report", "FAIL", "--output must name a .json file.")
            report["status"] = "failed"
        elif path.is_relative_to(PROJECT_ROOT / "backend") or path.is_relative_to(PROJECT_ROOT / "frontend"):
            add_check(report, "JSON report", "FAIL", "Choose a report path outside application source folders.")
            report["status"] = "failed"
        else:
            try:
                path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
                print(f"Report: {path}", flush=True)
            except OSError as exc:
                add_check(report, "JSON report", "FAIL", f"Could not write report ({type(exc).__name__}).")
                report["status"] = "failed"
    print("\n" + ("PASS: Requested local checks passed." if report["status"] == "passed" else
                  "FAIL: Resolve the failed checks above before relying on this installation."), flush=True)
    return 0 if report["status"] == "passed" else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--semgrep-only", action="store_true", help="Run just the real Semgrep positive-control scan.")
    parser.add_argument("--docker", action="store_true", help="Also require actual isolated SQLite regression/security tests.")
    parser.add_argument("--output", help="Optional JSON report path, for example semgrep-check.json.")
    args = parser.parse_args(argv)
    if args.semgrep_only and args.docker:
        parser.error("Use --docker with the default full check, not --semgrep-only.")
    report = {"created_at": datetime.now(timezone.utc).isoformat(), "python": platform.python_version(),
              "platform": platform.system(), "mode": "semgrep-only" if args.semgrep_only else "local",
              "docker_requested": args.docker, "checks": [],
              "scope": "Bundled fixtures only; no saved project changes, provider calls or advisory queries."}
    print("SecureCodeAI local verification", flush=True)
    print("Bundled fixtures only. No saved projects or database will be changed.\n", flush=True)
    if sys.version_info < (3, 11):
        add_check(report, "Python", "FAIL", "Python 3.11 or newer is required; use the project's virtual environment.")
        return write_report(report, args.output)
    needed = ("httpx", "packaging") if args.semgrep_only else (
        "httpx", "packaging", "fastapi", "uvicorn", "pydantic", "dotenv", "multipart")
    missing = [module for module in needed if importlib.util.find_spec(module) is None]
    if missing:
        add_check(report, "Application dependencies", "FAIL", "Missing modules: " + ", ".join(missing) +
                  ". Activate .venv and run python -m pip install -r requirements.txt.")
        return write_report(report, args.output)
    sys.path.insert(0, str(PROJECT_ROOT / "backend"))
    try:
        if not args.semgrep_only:
            # Load the same .env settings as the app, including SANDBOX_IMAGE.
            # Importing config computes paths; it does not open/create a database.
            from app import config  # noqa: F401
        from app.engines import tools
        from app.examples import EXAMPLES
    except Exception as exc:
        add_check(report, "Application imports", "FAIL", f"Cannot import installed adapters ({type(exc).__name__}).")
        return write_report(report, args.output)
    report["adapter_version"] = getattr(tools, "SEMGREP_ADAPTER_VERSION", "legacy/unmarked")
    report["adapter_file"] = str(Path(tools.__file__).resolve())
    print(f"Adapter: {report['adapter_file']}\nVersion: {report['adapter_version']}\nSemgrep backend: {tools._semgrep_backend()}\n", flush=True)
    if report["adapter_version"] == "legacy/unmarked":
        add_check(report, "Adapter version", "WARN", "Adapter has no version marker; check that the update was installed.")
    try:
        result = tools.run_semgrep(EXAMPLES["python-security"]["files"])
        scan_check(report, "Semgrep vulnerable Python fixture", result,
                   expected_cwes=("CWE-95", "CWE-295", "CWE-502"))
        if args.semgrep_only:
            return write_report(report, args.output)

        from app.engines import repair, sandbox, static
        from app.policy import generate_local_tests
        source = EXAMPLES["sqlite-demo"]["files"]
        scan_check(report, "Bandit vulnerable Python fixture",
                   tools.run_bandit(EXAMPLES["python-security"]["files"]), expected_cwes=("CWE-89",))
        before = static.scan(source)
        original_cwes = {f["cwe"] for f in before["findings"]}
        candidate = repair.propose(source, before["findings"])
        after = static.scan(candidate["files"])
        preserved = (set(source).issubset(candidate["files"])
                     and candidate["files"]["tests/test_accounts.py"] == source["tests/test_accounts.py"])
        repaired = ("CWE-89" in original_cwes and bool(candidate["changes"])
                    and not after["findings"] and preserved
                    and all(s["status"] == "passed" for s in after["syntax"]))
        add_check(report, "SQLite source repair", "PASS" if repaired else "FAIL",
                  "SQL finding removed; source syntax and original regressions preserved." if repaired else
                  "SQLite repair or source preservation did not meet the expected fixture result.",
                  findings_before=len(before["findings"]), findings_after=len(after["findings"]))
        scan_check(report, "Bandit repaired SQLite fixture", tools.run_bandit(candidate["files"]), expect_clean=True)
        scan_check(report, "Semgrep repaired SQLite fixture", tools.run_semgrep(candidate["files"]), expect_clean=True)
        bundle = generate_local_tests(source, before["findings"])
        expected = {"tests/test_securecodeai_policy.py", "tests/test_securecodeai_sql_inputs.py"}
        bundle_ok = bundle.get("behavioral") is True and expected.issubset(bundle["files"])
        add_check(report, "SQLite security test generation", "PASS" if bundle_ok else "FAIL",
                  "Policy and behavioral SQL test modules generated." if bundle_ok else
                  "Expected test modules were not generated.", generated_files=sorted(bundle["files"]))
        if args.docker:
            if repaired and bundle_ok:
                print("Running original and repaired fixtures inside Docker...", flush=True)
                baseline = sandbox.run_tests(source)
                candidate_run = sandbox.run_tests({**candidate["files"], **bundle["files"]})
                runtime_checks(report, baseline, candidate_run)
            else:
                add_check(report, "Docker tests", "FAIL", "Not run because the fixture repair or test bundle failed.")
        else:
            capability = sandbox.capability()
            add_check(report, "Docker execution", "WARN",
                      "Not requested. Run this command with --docker to verify real 3/10 test execution.",
                      available=capability.get("available", False))
        add_check(report, "External services", "WARN", "LLM providers and online dependency audits were not tested.")
    except Exception as exc:
        # Keep terminal/report content independent of provider credentials and source.
        add_check(report, "Verification execution", "FAIL", f"Unexpected {type(exc).__name__}; check the installed project files.")
    return write_report(report, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
