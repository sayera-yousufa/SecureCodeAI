"""Snapshot-based scan, propose, independently re-scan, and explicitly apply."""
from __future__ import annotations
from app import js_lab

import ast
import difflib
import time
from collections import Counter

from app.engines import static, repair, providers, tools, sandbox
from app import triage, retries
from app.files import files_hash, normalize_files, is_test_file
from app.evidence import compare_behavior, compare_regressions
from app.policy import generate_local_tests, source_policy_checks
from app.shared import stage, SEVERITY_WEIGHT
from app.storage import ConflictError, new_id, now
from app.verification import VERIFICATION_SCHEMA, gate_summary, integrity_check

DEFAULT_SCAN = {"llm": False, "provider": "gemini", "model": None, "dependencies_online": False,
                "bandit": True, "semgrep": True, "pip_audit": False, "npm_audit": False}


def merge_findings(stages):
    groups = {}
    for result in stages:
        for finding in result.get("findings", []):
            key = (finding["file"], finding["line"], finding["cwe"])
            if key not in groups:
                groups[key] = {**finding, "sources": [finding.get("source", result["name"])], "rule_ids": [finding["rule_id"]]}
            else:
                old = groups[key]
                sources = sorted(set(old["sources"] + [finding.get("source", result["name"])]))
                rules = sorted(set(old["rule_ids"] + [finding["rule_id"]]))
                can_fix = old["auto_fixable"] or finding["auto_fixable"]
                if finding["risk_score"] > old["risk_score"]:
                    old = {**finding}
                old.update(sources=sources, rule_ids=rules, auto_fixable=can_fix)
                groups[key] = old
    return sorted(groups.values(), key=lambda f: (-f["risk_score"], f["file"], f["line"]))


def report_for(project, config, update=lambda *_: None):
    config = {**DEFAULT_SCAN, **config}
    start = time.monotonic()
    update(12, "Parsing source and running built-in security rules.")
    raw = static.scan(project["files"])
    stages = [stage("builtin", "completed", "Built-in AST rules and clearly labeled lexical candidates.",
                    raw["findings"], raw.get("coverage", {}), raw.get("duration_ms", 0))]
    update(30, "Running installed static analyzers.")
    stages.append(tools.run_bandit(project["files"]) if config["bandit"] else stage("bandit", "skipped", "Disabled for this scan."))
    stages.append(tools.run_semgrep(project["files"]) if config["semgrep"] else stage("semgrep", "skipped", "Disabled for this scan."))
    update(48, "Inspecting dependency manifests and audit coverage.")
    stages.append(tools.scan_dependencies(project["files"], online=config["dependencies_online"],
                                         use_pip_audit=config["pip_audit"], use_npm_audit=config["npm_audit"]))
    update(66, "Running configured semantic analysis." if config["llm"] else "Semantic analysis is disabled for this scan.")
    if config["llm"]:
        try:
            stages.append(providers.analyze(project["files"], config["provider"], config.get("model")))
        except providers.ProviderError as exc:
            stages.append(stage("llm", "error", str(exc)))
    else:
        stages.append(stage("llm", "skipped", "Disabled. Enable to send project source to the selected provider."))
    findings = merge_findings(stages)
    counts = {level: sum(f["severity"] == level for f in findings) for level in SEVERITY_WEIGHT}
    return {"id": new_id(), "project_id": project["id"], "project_name": project["name"],
            "revision": project["revision"], "scope": "project", "created_at": now(), "files_hash": files_hash(project["files"]),
            "findings": findings, "stages": stages, "syntax": raw.get("syntax", []),
            "summary": {"total": len(findings), "by_severity": counts,
                        "risk_score": max((f["risk_score"] for f in findings), default=0), "files_scanned": len(project["files"])},
            "coverage": raw.get("coverage", {}), "config": config,
            "duration_ms": round((time.monotonic() - start) * 1000, 2),
            "limitations": ["No detected finding is not proof that a project is secure.",
                            "Risk scores are transparent prioritization heuristics, not CVSS.",
                            "Skipped or failed engines and unresolved dependency versions reduce coverage."]}


def _public_api(files):
    api = {}
    for path, content in files.items():
        if not path.endswith(".py") or is_test_file(path):
            continue
        try:
            tree = ast.parse(content)
        except (SyntaxError, ValueError, RecursionError):
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
                api[(path, node.name)] = ast.dump(node.args, include_attributes=False)
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                api[(path, node.name)] = "class"
                for child in node.body:
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and (not child.name.startswith("_") or child.name == "__init__"):
                        api[(path, node.name + "." + child.name)] = ast.dump(child.args, include_attributes=False)
    return api


def _finding_key(finding):
    # Line numbers may move after edits; line movement is not resolution.
    return (finding["file"], finding["cwe"])


def compare_findings(before, after):
    old_count = Counter(_finding_key(f) for f in before)
    new_count = Counter(_finding_key(f) for f in after)
    resolved, introduced, remaining = [], [], []
    for f in before:
        key = _finding_key(f)
        if new_count[key] > 0:
            remaining.append(f)
            new_count[key] -= 1
        else:
            resolved.append(f)
    for f in after:
        key = _finding_key(f)
        if old_count[key] > 0:
            old_count[key] -= 1
        else:
            introduced.append(f)
    return resolved, introduced, remaining


class Pipeline:
    def __init__(self, store):
        self.store = store

    def scan(self, project, config, update=lambda *_: None):
        report = report_for(project, config, update)
        if config.get("llm") and config.get("triage"):
            triage.review(project["files"], report, update)
        update(92, "Saving findings and engine evidence.")
        return self.store.save_artifact("scan", report, project["id"])

    def get_scan(self, project, scan_id=None):
        if scan_id:
            report = self.store.artifact(scan_id, "scan")
            if report["project_id"] != project["id"]:
                raise ValueError("The scan belongs to a different project.")
            if report.get("scope") == "candidate":
                raise ValueError("That scan describes a proposed patch. Scan the current project before starting another repair.")
            if report["revision"] != project["revision"] or report["files_hash"] != files_hash(project["files"]):
                raise ConflictError("Source changed since this scan. Scan the current revision before fixing.")
            return report
        for report in self.store.artifacts("scan", project["id"]):
            if report.get("scope") != "candidate" and report["revision"] == project["revision"] and report["files_hash"] == files_hash(project["files"]):
                return report
        return self.scan(project, DEFAULT_SCAN)

    def create_tests(self, project, provider="local", model=None, scan_id=None, update=lambda *_: None):
        report = self.get_scan(project, scan_id)
        update(20, "Generating reviewable security tests.")
        if provider == "local":
            result = generate_local_tests(project["files"], report["findings"])
        else:
            result = providers.generate_tests(project["files"], report["findings"], provider, model)
            result["kind"] = "llm"
        if not result["files"]:
            raise ValueError(result["explanation"])
        tests = normalize_files(result["files"])
        for path in tests:
            if not is_test_file(path) or not path.endswith(".py"):
                raise ValueError("Generated test bundles must contain only Python test files.")
            if path in project["files"]:
                raise ValueError(f"Generated tests attempted to replace existing file {path}. Existing regression tests are preserved.")
        syntax = static.validate_syntax(tests)
        if any(v["status"] == "failed" for v in syntax):
            raise ValueError("Generated tests contain invalid syntax; no test bundle was accepted.")
        normalize_files({**project["files"], **tests})
        if provider == "local":
            update(55, "Checking the original version in Docker.")
            run_result = sandbox.run_tests({**project["files"], **tests})
        else:
            run_result = {"status": "pending", "tests_run": 0,
                          "message": "Read these tests first. Approve them to use them during the next repair."}
        return self.store.save_artifact("test_bundle", {**result, "files": tests, "project_id": project["id"],
                      "base_hash": files_hash(project["files"]), "run_result": run_result, "syntax": syntax}, project["id"])

    def propose(self, project, request, update=lambda *_: None):
        return retries.run(self, project, request, update)

    def _propose_once(self, project, request, update=lambda *_: None, feedback=None):
        report = self.get_scan(project, request.get("scan_id"))
        update(15, "Preparing a patch against the exact scanned source.")
        strategy = request.get("strategy", "deterministic")
        if strategy == "deterministic":
            # Raw builtin findings retain their rule IDs after cross-engine de-duplication.
            raw = next(s for s in report["stages"] if s["name"] == "builtin")["findings"]
            result = repair.propose(project["files"], raw)
        else:
            result = providers.repair(project["files"], report["findings"], request.get("provider", "gemini"),
                                      request.get("model"), **({"feedback": feedback} if feedback else {}))
        proposed = normalize_files(result["files"])
        changes = result.get("changes", [])
        if not changes:
            changes = [{"file": name, "rule_id": "llm", "description": "LLM proposed source edit; independent validation required."}
                       for name in sorted(set(project["files"]) | set(proposed)) if project["files"].get(name) != proposed.get(name)]
        diff = "".join("".join(difflib.unified_diff(project["files"].get(p, "").splitlines(True), proposed.get(p, "").splitlines(True),
                         fromfile=f"a/{p}", tofile=f"b/{p}")) for p in sorted(set(project["files"]) | set(proposed)))
        choice = request.get("_retry_bundle") or request.get("test_bundle_id")
        bundles = [b for b in self.store.artifacts("test_bundle", project["id"])
                   if b.get("base_hash") == report["files_hash"]
                   and (b.get("kind") == "static_policy" or
                        (b.get("reviewed") and b.get("reviewed_hash") == files_hash(b["files"])))
                   and (b.get("id") == choice if choice else b.get("kind") == "static_policy")]
        if choice and not bundles:
            raise ConflictError("The selected checks have changed or need review. Choose checks for this version.")
        if bundles:
            bundle = bundles[0]
        else:
            generated = generate_local_tests(project["files"], report["findings"])
            normalize_files({**project["files"], **generated["files"]})
            collisions = sorted(set(generated["files"]) & set(project["files"]))
            if collisions:
                raise ValueError("Generated tests collide with existing test files: " + ", ".join(collisions) + ". Rename these files or create a separate reviewed test bundle first.")
            bundle = self.store.save_artifact("test_bundle", {**generated, "project_id": project["id"], "base_hash": files_hash(project["files"]),
                            "run_result": {"status": "pending", "message": "See the matching repair for before and after results.", "tests_run": 0}}, project["id"])
        patch = self.store.save_artifact("patch", {
            "project_id": project["id"], "base_revision": project["revision"], "base_hash": files_hash(project["files"]),
            "scan_id": report["id"], "strategy": strategy, "files": proposed, "original_files": project["files"],
            "changes": changes, "diff": diff, "unfixed": result.get("unfixed", []),
            "notes": result.get("notes", []) + ([result["explanation"]] if result.get("explanation") else []),
            "test_bundle_id": bundle["id"], "validation": None, "applied": False}, project["id"])
        update(40, "Patch produced. Independently validating the proposal.")
        # Preserve outer progress while individual scan stages report their progress.
        return self.validate(patch, {"run_tests": True, "dependencies_online": report["config"]["dependencies_online"]},
                             lambda pct, msg: update(40 + round(pct * 0.55), msg))

    def validate(self, patch, request, update=lambda *_: None):
        if patch["applied"]:
            raise ValueError("This patch was already applied. Scan the current project for new changes.")
        project = self.store.project(patch["project_id"])
        if project["revision"] != patch["base_revision"] or files_hash(project["files"]) != patch["base_hash"]:
            raise ConflictError("Project changed after this patch was created. Create a new patch against the current revision.")
        before = self.store.artifact(patch["scan_id"], "scan")
        original = patch["original_files"]
        candidate = patch["files"]
        bundle = self.store.artifact(patch["test_bundle_id"], "test_bundle")
        if (bundle.get("project_id") != project["id"] or bundle.get("base_hash") != patch["base_hash"]
                or files_hash(original) != patch["base_hash"] or before.get("files_hash") != patch["base_hash"]
                or before.get("project_id") != project["id"]):
            raise ConflictError("The checks, scan and original project must refer to the same source snapshot.")
        if (bundle.get("kind") != "static_policy"
                and (bundle.get("reviewed") is not True or bundle.get("reviewed_hash") != files_hash(bundle["files"]))):
            raise ConflictError("These tests need review. Confirm their exact contents before running them.")
        checks = []
        removed = sorted(set(original) - set(candidate))
        # Repairs can change application source only. Adding a test or test
        # configuration in the candidate would change the comparison itself.
        changed_tests = sorted(p for p in original.keys() | candidate.keys()
                               if is_test_file(p) and candidate.get(p) != original.get(p))
        collisions = sorted(set(bundle["files"]) & (original.keys() | candidate.keys()))
        old_api, new_api = _public_api(original), _public_api(candidate)
        changed_api = [f"{p}:{name}" for (p, name), signature in old_api.items() if new_api.get((p, name)) != signature]
        integrity_ok = not removed and not changed_tests and not changed_api and not collisions
        checks.append({"name": "Source and regression preservation", "status": "passed" if integrity_ok else "failed",
                       "message": "Original files, Python public signatures and regression tests preserved." if integrity_ok else "A file was removed, a public API or test was changed, or a test path overlaps the project.",
                       "details": {"removed": removed, "changed_tests": changed_tests, "changed_public_api": changed_api, "test_collisions": collisions}})
        integrity = integrity_check(original, candidate)
        checks.append(integrity)
        integrity_ok = integrity_ok and integrity["status"] == "passed"
        after_config = {**before["config"], "dependencies_online": request.get("dependencies_online", before["config"]["dependencies_online"])}
        after = report_for({**project, "files": candidate}, after_config, lambda p, m: update(round(p * .7), m))
        after.update(scope="candidate", patch_id=patch["id"], base_revision=patch["base_revision"])
        self.store.save_artifact("scan", after, project["id"])
        bad_syntax = [r for r in after["syntax"] if r["status"] == "failed"]
        skipped_syntax = [r for r in after["syntax"] if r["status"] == "skipped"]
        checks.append({"name": "Syntax", "status": "failed" if bad_syntax else ("partial" if skipped_syntax else "passed"),
                       "message": f"{len(bad_syntax)} invalid, {len(skipped_syntax)} not parsed.", "details": after["syntax"]})
        before_stages = {s["name"]: s for s in before["stages"]}
        after_stages = {s["name"]: s for s in after["stages"]}
        lost = [name for name, result in before_stages.items() if result["status"] == "completed" and after_stages.get(name, {}).get("status") != "completed"]
        resolved, introduced, remaining = compare_findings(before["findings"], after["findings"])
        # If a previously successful engine disappears, its absence is not proof of a fix.
        uncertain = []
        if lost:
            uncertain = resolved
            resolved = []
        checks.append({"name": "Independent security re-scan", "status": "failed" if introduced else ("partial" if remaining or lost else "passed"),
                       "message": f"{len(resolved)} resolved, {len(remaining)} remaining, {len(introduced)} introduced; missing previous engines: {', '.join(lost) or 'none'}.",
                       "details": {"missing_engines": lost, "resolution_unconfirmed": uncertain}})
        policies = source_policy_checks(candidate)
        checks.append({"name": "Static source policies", "status": "passed" if policies and all(c["status"] == "passed" for c in policies) else "partial",
                       "message": "Parsed source only; this check does not execute application behavior.", "details": policies})
        has_regression = any(is_test_file(p) and p.endswith(".py") for p in original)
        enabled = request.get("run_tests", True) and integrity_ok and bool(bundle["files"] or has_regression)
        blocked = {"status": "blocked", "tests_run": 0, "output": "", "exit_code": None,
                   "message": "Tests were disabled." if integrity_ok else "Source preservation failed. No tests were run."}
        if not bundle["files"] and not has_regression:
            blocked["message"] = "No compatible tests for this project. Source checks only. For the JavaScript demo, open a fresh JavaScript review lab."
        # Each comparison runs fresh. A previous test-generation preview is
        # never treated as conclusive evidence for a later patch.
        update(71, "Checking existing features on the original project.")
        baseline_run = sandbox.run_tests(original) if enabled and has_regression else {
            **blocked, "message": "No original feature tests found." if not has_regression else blocked["message"]}
        update(79, "Running added checks on the original version.")
        original_run = sandbox.run_tests({**original, **bundle["files"]}) if enabled else blocked
        update(89, "Running the same checks on the proposed version.")
        candidate_run = sandbox.run_tests({**candidate, **bundle["files"]}) if enabled else blocked
        # Loading the exact lab module in every passing Node test also verifies
        # its syntax on machines without a host Node installation.
        if (original.get("app.js") == js_lab.SOURCE and bundle["files"] == {js_lab.PATH: js_lab.SECURITY}
                and candidate_run.get("status") == "passed"
                and any(case.get("file") == js_lab.PATH and case.get("status") == "passed"
                        for case in candidate_run.get("details", {}).get("test_cases", []))):
            for row in skipped_syntax:
                if row["file"] == "app.js":
                    row.update(status="passed", message="Node.js loaded the module during the Docker checks.")
            skipped_syntax = [row for row in skipped_syntax if row["status"] == "skipped"]
            syntax_check = next(c for c in checks if c["name"] == "Syntax")
            syntax_check.update(status="failed" if bad_syntax else ("partial" if skipped_syntax else "passed"),
                                message=f"{len(bad_syntax)} invalid, {len(skipped_syntax)} not parsed.")
        evidence = compare_behavior(bundle, original, baseline_run, original_run, candidate_run)
        regression = compare_regressions(baseline_run, candidate_run, has_tests=has_regression)
        baseline_detail = baseline_run.get("details", {})
        candidate_detail = candidate_run.get("details", {})
        missing_test_ids = sorted(set(baseline_detail.get("test_ids", [])) - set(candidate_detail.get("test_ids", [])))
        observed_files = {case.get("file") for case in candidate_detail.get("test_cases", [])}
        missing_generated = sorted(set(bundle["files"]) - observed_files)
        tests_ok = (baseline_run["status"] == "passed" and candidate_run["status"] == "passed"
                    and 0 < baseline_run["tests_run"] < candidate_run["tests_run"]
                    and not baseline_detail.get("skipped", 0) and not candidate_detail.get("skipped", 0)
                    and bool(baseline_detail.get("test_ids")) and not missing_test_ids and not missing_generated)
        runtime_failed = (candidate_run["status"] == "failed" or evidence["status"] == "failed"
                          or regression["status"] == "failed")
        checks.append({"name": "Behavioral and regression execution", "status": "passed" if tests_ok else ("failed" if runtime_failed else "partial"),
                       "message": f"Original feature tests {baseline_run['status']}. Proposed version with all checks {candidate_run['status']}.",
                       "details": {"baseline": baseline_run, "candidate": candidate_run, "bundle_id": bundle["id"],
                                   "missing_baseline_tests": missing_test_ids, "missing_generated_modules": missing_generated}})
        checks.append({"name": "Before and after behavior", "status": "passed" if evidence["status"] == "confirmed" else
                       ("failed" if evidence["status"] == "failed" else "partial"), "message": evidence["message"], "details": evidence})
        checks.append({"name": "Existing feature regression", "status": regression["status"],
                       "message": regression["message"], "details": regression})
        requested_missing = [s["name"] for s in after["stages"] if s["name"] == "builtin" and s["status"] != "completed"
                             or s["name"] in {"bandit", "semgrep"} and after_config.get(s["name"]) and s["status"] != "completed"
                             or s["name"] == "llm" and after_config["llm"] and s["status"] != "completed"]
        dependency_stage = after_stages.get("dependencies", {})
        dep_details = dependency_stage.get("details", {})
        inventory = dep_details.get("inventory", [])
        dependency_incomplete = bool(inventory) and (not after_config["dependencies_online"] or dependency_stage.get("status") != "completed")
        # External audits may report unresolved ranges or partial service coverage.
        dep_cov = dep_details.get("coverage", {})
        if isinstance(dep_cov, dict) and (dep_cov.get("unresolved", 0) or dep_cov.get("unresolved_count", 0) or dep_cov.get("unresolved_versions", 0) or dep_cov.get("errors", 0) or bool(inventory) and dep_cov.get("complete") is False):
            dependency_incomplete = True
        has_manifest = bool(dep_details.get("manifests")) or isinstance(dep_cov, dict) and bool(dep_cov.get("manifests"))
        if dep_details.get("errors") or (has_manifest or after_config["dependencies_online"] or after_config["pip_audit"] or after_config["npm_audit"]) and dependency_stage.get("status") in {"error", "blocked"}:
            dependency_incomplete = True
        checks.append({"name": "Requested engine coverage", "status": "partial" if requested_missing or dependency_incomplete else "passed",
                       "message": f"Unavailable requested engines: {', '.join(requested_missing) or 'none'}. " + ("Dependency vulnerability audit incomplete." if dependency_incomplete else "See engine results for scope.")})
        failed = not integrity_ok or bool(bad_syntax) or bool(introduced) or runtime_failed
        all_checks_passed = all(c["status"] == "passed" for c in checks)
        status = "failed" if failed else ("verified" if all_checks_passed and patch["diff"] else "partial")
        message = {"failed": "Patch failed one or more checks and cannot be applied through the approval endpoint.",
                   "partial": "Static checks completed, but verification is incomplete. Review the remaining checks before explicitly applying.",
                   "verified": "All enabled validation checks passed for this snapshot. This is evidence within the recorded test and rule coverage, not proof of universal security."}[status]
        patch["validation"] = {"status": status, "message": message, "checks": checks, "created_at": now(),
                               "verification_schema": VERIFICATION_SCHEMA,
                               "before_count": len(before["findings"]), "after_count": len(after["findings"]),
                               "resolved": resolved, "introduced": introduced, "remaining": remaining,
                               "tests": candidate_run, "baseline_tests": baseline_run,
                               "original_with_checks": original_run, "evidence": evidence, "regression": regression,
                               "before_report": before, "after_report": after, "candidate_hash": files_hash(candidate)}
        patch["validation"]["gates"] = gate_summary(patch["validation"], has_change=bool(patch["diff"]))
        return self.store.save_artifact("patch", patch, project["id"])

    def apply(self, patch, expected_revision, acknowledge_unverified=False):
        if patch["applied"]:
            raise ConflictError("This patch was already applied.")
        if not patch["diff"]:
            raise ValueError("No source changes were produced. There is nothing to apply.")
        validation = patch.get("validation")
        if not validation or validation["status"] == "failed":
            raise ValueError("The patch must pass validation before it can be applied. Failed checks cannot be overridden.")
        evidence = validation.get("evidence") or {}
        if (validation.get("verification_schema") != VERIFICATION_SCHEMA or not evidence
                or (validation["status"] == "verified" and evidence.get("status") != "confirmed")):
            raise ConflictError("Run Check again with the current validator before applying this earlier proposal.")
        if validation.get("candidate_hash") != files_hash(patch["files"]):
            raise ConflictError("Candidate changed after validation; validate again.")
        if validation["status"] != "verified" and not acknowledge_unverified:
            raise ValueError("Verification is partial. Explicitly acknowledge the incomplete checks to apply this reviewed patch.")
        if expected_revision != patch["base_revision"]:
            raise ConflictError("This patch was created for another project revision. Create a new patch.")
        project = self.store.update_project(patch["project_id"], patch["files"], expected_revision)
        patch.update(applied=True, applied_at=now(), applied_revision=project["revision"], approved_with_partial_validation=validation["status"] != "verified")
        self.store.save_artifact("patch", patch, project["id"])
        return project
