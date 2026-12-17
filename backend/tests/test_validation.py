"""Validation integrity: engine loss, immutable tests, baseline and apply gates.

Orchestration cases mock the runtime. A separate Docker integration test runs
only when SCAI_RUN_DOCKER_TESTS=1 is set explicitly.
"""
import copy
import difflib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch as mock_patch

from app.engines import sandbox, static
from app.evidence import compare_behavior
from app.examples import EXAMPLES
from app.policy import generate_local_tests
from app.files import files_hash
from app.pipeline import Pipeline, compare_findings
from app.shared import make_finding, stage
from app.storage import Store, ConflictError, new_id, now


class ValidationIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store("sqlite:///" + str(Path(self.temp.name) / "test.db"))
        self.pipeline = Pipeline(self.store)
        self.original = {
            "app.py": "import requests\n\ndef fetch(url):\n    return requests.get(url, verify=False)\n",
            "tests/test_app.py": "def test_contract():\n    assert True\n",
        }
        self.candidate = {**self.original, "app.py": self.original["app.py"].replace("verify=False", "verify=True")}
        self.config = {"llm": False, "provider": "gemini", "model": None,
                       "dependencies_online": False, "bandit": False, "semgrep": False,
                       "pip_audit": False, "npm_audit": False}
        self.project = self.store.create_project("Validation fixture", "python", self.original)
        self.before = self.make_report(self.original)
        self.store.save_artifact("scan", self.before, self.project["id"])
        self.added_tests = {"tests/test_generated.py":
                            "from app import fetch\nfrom unittest.mock import patch\n\n"
                            "def test_security():\n    with patch('app.requests.get') as fake:\n"
                            "        fetch('example')\n        assert fake.call_args.kwargs['verify'] is True\n"}
        self.bundle = self.store.save_artifact("test_bundle", {
            "project_id": self.project["id"], "base_hash": files_hash(self.original),
            "kind": "reviewed_python", "behavioral": True, "reviewed": True,
            "files": self.added_tests, "reviewed_hash": files_hash(self.added_tests),
        }, self.project["id"])

    def make_report(self, files, extra_stages=None):
        raw = static.scan(files)
        stages = [stage("builtin", "completed", findings=raw["findings"]),
                  stage("bandit", "skipped"), stage("semgrep", "skipped"),
                  stage("dependencies", "completed", details={"inventory": [], "coverage": {"complete": True}}),
                  stage("llm", "skipped")]
        for replacement in extra_stages or []:
            stages = [s for s in stages if s["name"] != replacement["name"]] + [replacement]
        findings = [f for s in stages for f in s["findings"]]
        return {"id": new_id(), "project_id": self.project["id"], "revision": 1, "created_at": now(),
                "files_hash": files_hash(files), "findings": findings, "stages": stages,
                "syntax": raw["syntax"], "config": dict(self.config), "coverage": raw["coverage"],
                "summary": {"total": len(findings)}}

    def make_patch(self, files=None):
        files = copy.deepcopy(files or self.candidate)
        diff = "".join("".join(difflib.unified_diff(self.original.get(p, "").splitlines(True), files.get(p, "").splitlines(True)))
                       for p in sorted(set(self.original) | set(files)))
        return self.store.save_artifact("patch", {
            "project_id": self.project["id"], "base_revision": 1, "base_hash": files_hash(self.original),
            "scan_id": self.before["id"], "test_bundle_id": self.bundle["id"],
            "files": files, "original_files": copy.deepcopy(self.original), "diff": diff,
            "applied": False, "validation": None,
        }, self.project["id"])

    @staticmethod
    def run_result(status="passed", count=1, skipped=0):
        ids = ((["tests.test_app::test_contract"] if count else [])
               + (["tests.test_generated::test_security"] if count > 1 else [])
               + [f"tests.test_app::test_extra_{i}" for i in range(max(0, count - 2))])
        failures = int(status == "failed")
        rows = [{"id": name, "file": name.split("::")[0].replace(".", "/") + ".py",
                 "status": "failed" if failures and i == len(ids) - 1 else "passed",
                 "assertion": bool(failures and i == len(ids) - 1)} for i, name in enumerate(ids)]
        return {"status": status, "message": "mocked orchestration test", "tests_run": count,
                "exit_code": failures, "output": "", "details": {
                    "skipped": skipped, "collected": count + skipped, "failures": failures,
                    "errors": 0, "runner_version": 2, "pytest_exit": failures, "report_valid": True,
                    "test_ids": ids, "test_cases": rows}}

    def validate(self, patch=None, after=None, runs=None):
        patch = patch or self.make_patch()
        after = after or self.make_report(patch["files"])
        runs = runs or [self.run_result(count=1), self.run_result(count=2)]
        if len(runs) == 2:
            middle = self.run_result("failed", 2) if runs[0]["status"] != "blocked" else runs[0]
            runs = [runs[0], middle, runs[1]]
        with mock_patch("app.pipeline.report_for", return_value=after), mock_patch("app.pipeline.sandbox.run_tests", side_effect=runs) as runner:
            result = self.pipeline.validate(patch, {"run_tests": True})
        return result, runner

    def test_all_completed_checks_can_be_verified(self):
        result, runner = self.validate()
        self.assertEqual(result["validation"]["status"], "verified")
        self.assertEqual(len(result["validation"]["resolved"]), 1)
        self.assertEqual(runner.call_count, 3)
        evidence = result["validation"]["evidence"]
        self.assertEqual(evidence["status"], "confirmed")
        self.assertEqual(evidence["origin"], "user-reviewed")
        self.assertEqual(evidence["count"], 1)
        self.assertEqual(evidence["matched_ids"], ["tests.test_generated::test_security"])
        self.assertEqual(runner.call_args_list[0].args[0], self.original)
        self.assertEqual(runner.call_args_list[1].args[0], {**self.original, **self.added_tests})
        self.assertEqual(runner.call_args_list[2].args[0], {**self.candidate, **self.added_tests})

    def test_bundled_lab_excludes_a_policy_only_transition(self):
        """Use simulated pytest reports, never execute a submitted project locally."""
        original = EXAMPLES["sqlite-demo"]["files"]
        bundle = {**generate_local_tests(original, []), "id": "demo"}
        baseline, before, after = self.run_result(), self.run_result("failed", 3), self.run_result(count=3)
        for run in (baseline, before, after):
            details = run["details"]
            for case, path, function in zip(details["test_cases"],
                    ("tests/test_accounts.py", "tests/test_securecodeai_sql_inputs.py", "tests/test_securecodeai_policy.py"),
                    ("test_known_user", "test_sql_input_cannot_change_query[example]", "test_no_dynamic_sql_fstrings[accounts.py]")):
                case.update(file=path, id=path.removesuffix(".py").replace("/", ".") + "::" + function)
            details["test_ids"] = [c["id"] for c in details["test_cases"]]
        outcome = compare_behavior(bundle, original, baseline, before, after)
        self.assertEqual(outcome["origin"], "independent")
        self.assertEqual(outcome["status"], "inconclusive")
        before["details"]["test_cases"][1].update(status="failed", assertion=True)
        before["details"]["failures"] = 2
        outcome = compare_behavior(bundle, original, baseline, before, after)
        self.assertEqual(outcome["status"], "confirmed")
        self.assertEqual(outcome["count"], 1)
        self.assertIn("test_sql_input_cannot_change_query", outcome["matched_ids"][0])

    def test_already_passing_behavior_is_not_evidence_of_repair(self):
        result, _ = self.validate(runs=[self.run_result(), self.run_result(count=2), self.run_result(count=2)])
        self.assertEqual(result["validation"]["status"], "partial")
        self.assertEqual(result["validation"]["evidence"]["count"], 0)

    def test_exception_or_incomplete_report_does_not_count_as_fixed_assertion(self):
        for key in ("exception", "errors", "skipped", "report_valid", "runner_version", "pytest_exit", "duplicate",
                    "different_parameter", "different_path", "xfail", "absent_baseline"):
            with self.subTest(key=key):
                before = self.run_result("failed", 2)
                details = before["details"]
                cases = details["test_cases"]
                if key == "exception":
                    cases[1]["assertion"] = False
                elif key in ("errors", "skipped", "runner_version"):
                    details[key] = 1
                elif key == "report_valid":
                    details[key] = False
                elif key == "pytest_exit":
                    details[key] = 2
                elif key == "duplicate":
                    cases[1]["id"] = details["test_ids"][1] = details["test_ids"][0]
                elif key == "different_parameter":
                    cases[1]["id"] = details["test_ids"][1] = "tests.test_generated::test_security[new]"
                elif key == "different_path":
                    cases[1]["file"] = "another/test_generated.py"
                elif key == "xfail":
                    cases[1]["xfail"] = True
                elif key == "absent_baseline":
                    cases[0]["id"] = details["test_ids"][0] = "tests.test_app::test_other"
                result, _ = self.validate(runs=[self.run_result(), before, self.run_result(count=2)])
                disappeared = key in {"different_parameter", "absent_baseline"}
                self.assertEqual(result["validation"]["status"], "failed" if disappeared else "partial")
                self.assertEqual(result["validation"]["evidence"]["status"], "failed" if disappeared else "inconclusive")

    def test_complete_candidate_report_cannot_drop_an_original_feature_test(self):
        candidate = self.run_result(count=2)
        candidate["details"]["test_ids"][0] = "tests.test_app::test_replacement"
        candidate["details"]["test_cases"][0]["id"] = candidate["details"]["test_ids"][0]
        result, _ = self.validate(runs=[self.run_result(), self.run_result("failed", 2), candidate])
        self.assertEqual(result["validation"]["status"], "failed")
        self.assertEqual(result["validation"]["regression"]["status"], "failed")
        self.assertEqual(result["validation"]["regression"]["missing_ids"], ["tests.test_app::test_contract"])
        with self.assertRaises(ValueError):
            self.pipeline.apply(result, 1, acknowledge_unverified=True)

    def test_skipping_a_previously_passing_feature_is_a_regression(self):
        candidate = self.run_result(count=2)
        candidate["details"]["test_cases"][0].update(status="skipped", file=None)
        candidate["details"]["skipped"] = 1
        candidate["tests_run"] = 1
        result, _ = self.validate(runs=[self.run_result(), self.run_result("failed", 2), candidate])
        self.assertEqual(result["validation"]["regression"]["status"], "failed")
        self.assertEqual(result["validation"]["status"], "failed")

    def test_behavior_failure_does_not_mislabel_passing_original_features(self):
        result, _ = self.validate(runs=[self.run_result(), self.run_result("failed", 2),
                                        self.run_result("failed", 2)])
        gates = {g["id"]: g for g in result["validation"]["gates"]}
        self.assertEqual(gates["exploit"]["status"], "failed")
        self.assertEqual(gates["regression"]["status"], "passed")
        self.assertEqual(result["validation"]["status"], "failed")

    def test_newly_failing_check_cannot_be_hidden_by_another_repaired_check(self):
        before, after = self.run_result(count=3), self.run_result("failed", 3)
        for run in (before, after):
            run["details"]["test_ids"][2] = "tests.test_generated::test_other_behavior"
            run["details"]["test_cases"][2].update(id=run["details"]["test_ids"][2], file="tests/test_generated.py")
        before.update(status="failed", exit_code=1)
        before["details"].update(failures=1, pytest_exit=1)
        before["details"]["test_cases"][1].update(status="failed", assertion=True)
        result, _ = self.validate(runs=[self.run_result(), before, after])
        evidence = result["validation"]["evidence"]
        self.assertEqual(evidence["status"], "failed")
        self.assertEqual(evidence["details"]["newly_failing_ids"], ["tests.test_generated::test_other_behavior"])
        self.assertEqual(result["validation"]["status"], "failed")

    def test_five_gates_are_saved_with_the_proposal(self):
        result, _ = self.validate()
        gates = result["validation"]["gates"]
        self.assertEqual([g["id"] for g in gates], ["apply", "honest", "rescan", "exploit", "regression"])
        self.assertTrue(all(g["status"] == "passed" for g in gates))
        self.assertEqual(self.store.artifact(result["id"], "patch")["validation"]["gates"], gates)
        result["validation"].pop("verification_schema")
        with self.assertRaises(ConflictError):
            self.pipeline.apply(result, 1, acknowledge_unverified=True)

    def test_scanner_suppression_blocks_runtime_and_application(self):
        candidate = {**self.candidate, "app.py": self.candidate["app.py"] + "# nosec\n"}
        result, runner = self.validate(patch=self.make_patch(candidate))
        self.assertEqual(result["validation"]["status"], "failed")
        runner.assert_not_called()
        honest = next(g for g in result["validation"]["gates"] if g["id"] == "honest")
        self.assertEqual(honest["status"], "failed")

    def test_source_inspection_is_not_behavioral_even_after_review(self):
        files = {"tests/test_generated.py":
                 "from pathlib import Path\n\ndef test_security():\n    assert 'verify=True' in Path('app.py').read_text()\n"}
        self.bundle.update(files=files, reviewed_hash=files_hash(files))
        self.store.save_artifact("test_bundle", self.bundle, self.project["id"])
        result, _ = self.validate()
        self.assertEqual(result["validation"]["status"], "partial")
        self.assertEqual(result["validation"]["evidence"]["count"], 0)

    def test_changed_reviewed_tests_are_never_executed(self):
        self.bundle["files"]["tests/test_generated.py"] += "\n# further edits\n"
        self.store.save_artifact("test_bundle", self.bundle, self.project["id"])
        with mock_patch("app.pipeline.sandbox.run_tests") as run:
            with self.assertRaises(ConflictError):
                self.pipeline.validate(self.make_patch(), {"run_tests": True})
        run.assert_not_called()

    def test_ai_provenance_requires_review_and_remains_distinct(self):
        self.bundle.update(kind="llm", reviewed=False)
        self.store.save_artifact("test_bundle", self.bundle, self.project["id"])
        with self.assertRaises(ConflictError):
            self.validate()
        self.bundle.update(reviewed=True)
        self.store.save_artifact("test_bundle", self.bundle, self.project["id"])
        result, _ = self.validate()
        self.assertEqual(result["validation"]["evidence"]["origin"], "ai-reviewed")
        self.assertEqual(result["validation"]["evidence"]["status"], "confirmed")

    def test_repair_cannot_add_tests(self):
        candidate = {**self.candidate, "tests/test_added.py": "def test_extra():\n    assert True\n"}
        result, runner = self.validate(patch=self.make_patch(candidate))
        self.assertEqual(result["validation"]["status"], "failed")
        runner.assert_not_called()

    def test_same_test_still_failing_blocks_patch(self):
        result, _ = self.validate(runs=[self.run_result(), self.run_result("failed", 2),
                                        self.run_result("failed", 2)])
        self.assertEqual(result["validation"]["status"], "failed")
        self.assertEqual(result["validation"]["evidence"]["status"], "failed")
        with self.assertRaises(ValueError):
            self.pipeline.apply(result, 1, acknowledge_unverified=True)

    def test_missing_previous_engine_never_counts_its_absence_as_resolved(self):
        bandit = make_finding("B999", "bandit-only example", file="app.py", line=2, cwe="CWE-999", source="bandit")
        self.config["bandit"] = True
        self.before = self.make_report(self.original, [stage("bandit", "completed", findings=[bandit])])
        self.store.save_artifact("scan", self.before, self.project["id"])
        after = self.make_report(self.candidate, [stage("bandit", "skipped", "Tool unavailable")])
        result, _ = self.validate(after=after)
        self.assertEqual(result["validation"]["status"], "partial")
        self.assertEqual(result["validation"]["resolved"], [])
        rescan = next(c for c in result["validation"]["checks"] if c["name"] == "Independent security re-scan")
        self.assertIn("bandit", rescan["details"]["missing_engines"])
        self.assertTrue(rescan["details"]["resolution_unconfirmed"])

    def test_line_movement_is_not_vulnerability_resolution(self):
        before = [make_finding("X", "issue", file="app.py", line=3, cwe="CWE-89")]
        after = [make_finding("X", "issue", file="app.py", line=20, cwe="CWE-89")]
        resolved, introduced, remaining = compare_findings(before, after)
        self.assertEqual(resolved, [])
        self.assertEqual(introduced, [])
        self.assertEqual(remaining, before)

    def test_failing_original_regressions_prevent_verified_status(self):
        result, _ = self.validate(runs=[self.run_result("failed", 1), self.run_result("passed", 2)])
        self.assertNotEqual(result["validation"]["status"], "verified")

    def test_changed_regression_test_fails_and_cannot_be_overridden(self):
        candidate = {**self.candidate, "tests/test_app.py": "def test_contract():\n    pass\n"}
        result, runner = self.validate(patch=self.make_patch(candidate))
        self.assertEqual(result["validation"]["status"], "failed")
        self.assertEqual(runner.call_count, 0)
        with self.assertRaises(ValueError):
            self.pipeline.apply(result, 1, acknowledge_unverified=True)

    def test_removed_function_fails_preservation_gate(self):
        candidate = {**self.candidate, "app.py": "# whole API removed\n"}
        result, _ = self.validate(patch=self.make_patch(candidate))
        self.assertEqual(result["validation"]["status"], "failed")
        details = result["validation"]["checks"][0]["details"]
        self.assertIn("app.py:fetch", details["changed_public_api"])

    def test_removed_file_fails_preservation_gate(self):
        candidate = {"tests/test_app.py": self.original["tests/test_app.py"]}
        result, _ = self.validate(patch=self.make_patch(candidate))
        self.assertEqual(result["validation"]["status"], "failed")
        self.assertIn("app.py", result["validation"]["checks"][0]["details"]["removed"])

    def test_original_tests_override_bundle_duplicates(self):
        self.bundle["kind"] = "static_policy"
        self.bundle["files"]["tests/test_app.py"] = "raise RuntimeError('generated tests must not replace originals')\n"
        self.store.save_artifact("test_bundle", self.bundle, self.project["id"])
        result, runner = self.validate()
        if runner.call_count:
            self.assertEqual(runner.call_args_list[-1].args[0]["tests/test_app.py"], self.original["tests/test_app.py"])
        else:
            self.assertEqual(result["validation"]["status"], "failed")

    def test_sandbox_blocked_requires_explicit_partial_acknowledgement(self):
        blocked = self.run_result("blocked", 0)
        result, _ = self.validate(runs=[blocked, blocked])
        self.assertEqual(result["validation"]["status"], "partial")
        with self.assertRaises(ValueError):
            self.pipeline.apply(result, 1)
        applied = self.pipeline.apply(result, 1, acknowledge_unverified=True)
        self.assertEqual(applied["files"], self.candidate)
        self.assertEqual(applied["revision"], 2)

    def test_changed_candidate_after_validation_requires_revalidation(self):
        result, _ = self.validate()
        result["files"]["app.py"] += "\n# changed after verification\n"
        with self.assertRaises(ConflictError):
            self.pipeline.apply(result, 1, acknowledge_unverified=True)

    def test_stale_project_revision_cannot_accept_patch(self):
        result, _ = self.validate()
        self.store.update_project(self.project["id"], {**self.original, "note.txt": "new"}, 1)
        with self.assertRaises(ConflictError):
            self.pipeline.apply(result, 1, acknowledge_unverified=True)

    def test_skipped_runtime_cases_cannot_be_called_verified(self):
        result, _ = self.validate(runs=[self.run_result(count=2), self.run_result(count=1, skipped=2)])
        self.assertNotEqual(result["validation"]["status"], "verified")

    def test_fewer_executed_tests_cannot_be_called_verified(self):
        result, _ = self.validate(runs=[self.run_result(count=3), self.run_result(count=1)])
        self.assertNotEqual(result["validation"]["status"], "verified")

    def test_generated_security_tests_must_actually_be_collected(self):
        candidate = self.run_result(count=2)
        candidate["details"]["test_ids"] = ["tests.test_app::test_contract", "tests.test_app::test_other"]
        result, _ = self.validate(runs=[self.run_result(count=1), candidate])
        self.assertEqual(result["validation"]["status"], "partial")

    def test_static_policies_are_not_behavioral_security_tests(self):
        self.bundle["kind"] = "static_policy"
        self.bundle["behavioral"] = False
        self.store.save_artifact("test_bundle", self.bundle, self.project["id"])
        result, _ = self.validate()
        self.assertEqual(result["validation"]["status"], "partial")

    def test_malformed_manifest_with_empty_inventory_is_not_verified(self):
        invalid_dependencies = stage("dependencies", "error", "Manifest parse failed", details={
            "inventory": [], "manifests": ["requirements.txt"],
            "errors": [{"file": "requirements.txt", "message": "Unsupported requirement syntax"}],
            "coverage": {"complete": False, "manifests": 1, "packages_total": 0, "unresolved_versions": 0},
        })
        self.before = self.make_report(self.original, [invalid_dependencies])
        self.store.save_artifact("scan", self.before, self.project["id"])
        after = self.make_report(self.candidate, [invalid_dependencies])
        result, _ = self.validate(after=after)
        self.assertNotEqual(result["validation"]["status"], "verified")

    def test_fallback_generated_tests_cannot_silently_collide(self):
        original = {**self.original, "tests/test_securecodeai_policy.py": "def test_user_policy():\n    assert True\n"}
        project = self.store.create_project("Collision fixture", "python", original)
        raw = static.scan(original)
        report = {**self.before, "id": new_id(), "project_id": project["id"], "files_hash": files_hash(original),
                  "findings": raw["findings"], "stages": [stage("builtin", "completed", findings=raw["findings"])]}
        self.store.save_artifact("scan", report, project["id"])
        with mock_patch.object(self.pipeline, "validate", side_effect=lambda patch, *_: patch):
            try:
                proposed = self.pipeline.propose(project, {"strategy": "deterministic", "scan_id": report["id"]})
            except ValueError:
                return  # A clear collision error is an acceptable safe outcome.
        bundle = self.store.artifact(proposed["test_bundle_id"], "test_bundle")
        self.assertFalse(set(bundle["files"]) & set(original), "Generated security tests must have collision-free paths.")


class BehaviorRunnerTests(unittest.TestCase):
    @unittest.skipUnless(os.getenv("SCAI_RUN_DOCKER_TESTS") == "1", "Opt-in Docker integration test")
    def test_real_docker_matches_assertion_and_excludes_application_exception(self):
        """Harmless arithmetic fixture exercises the three isolated runs."""
        original = {"arithmetic.py": "def twice(x):\n    return x if x else 1 / x\n",
                    "tests/test_existing.py": "from arithmetic import twice\ndef test_original():\n    assert twice(1) > 0\n"}
        candidate = {**original, "arithmetic.py": "def twice(x):\n    return x * 2\n"}
        checks = {"tests/test_behavior.py": "from arithmetic import twice\n"
                  "def test_double():\n    assert twice(2) == 4\n"
                  "def test_zero():\n    assert twice(0) == 0\n"}
        bundle = {"id": "arithmetic", "files": checks, "kind": "reviewed_python",
                  "reviewed": True, "reviewed_hash": files_hash(checks)}
        result = compare_behavior(bundle, original, sandbox.run_tests(original),
                                  sandbox.run_tests({**original, **checks}),
                                  sandbox.run_tests({**candidate, **checks}))
        self.assertEqual(result["status"], "confirmed", result)
        self.assertEqual(result["count"], 1)
        self.assertIn("test_double", result["matched_ids"][0])
        self.assertEqual(result["details"]["ignored_exceptions"], 1)

if __name__ == "__main__":
    unittest.main()
