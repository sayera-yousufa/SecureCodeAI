"""Substantive checks for preserved routes, honest repairs and missing proof."""
from __future__ import annotations

import unittest

from app.verification import integrity_check, gate_summary


class IntegrityTests(unittest.TestCase):
    def issues(self, original, candidate):
        return integrity_check(original, candidate)["details"]["issues"]

    def test_route_or_http_method_cannot_be_removed_while_function_is_kept(self):
        source = "@app.route('/record', methods=['GET', 'POST'])\ndef record():\n    return {'ok': True}\n"
        for after in (source.replace("@app.route('/record', methods=['GET', 'POST'])\n", ""),
                      source.replace("['GET', 'POST']", "['GET']"), source.replace("'/record'", "'/removed'")):
            with self.subTest(after=after):
                issues = self.issues({"app.py": source}, {"app.py": after})
                self.assertTrue(any(row["kind"] == "route_removed" for row in issues))
        self.assertEqual(self.issues({"app.py": source}, {"app.py": source.replace("True", "False")}), [])

    def test_private_function_removal_is_detected(self):
        source = "def _helper(value):\n    return value.strip()\n\ndef main(value):\n    return _helper(value)\n"
        after = "def main(value):\n    return value\n"
        self.assertTrue(any(i["kind"] == "function_removed" for i in self.issues({"app.py": source}, {"app.py": after})))

    def test_guard_identity_shortcut_is_scoped_to_changed_protection_helpers(self):
        new = "def sanitize_name(value):\n    return value\n"
        self.assertTrue(any(i["kind"] == "identity_guard" for i in self.issues({"app.py": ""}, {"app.py": new})))
        self.assertEqual(self.issues({"app.py": new}, {"app.py": new + "# formatting\n"}), [])
        self.assertEqual(self.issues({"app.py": ""}, {"app.py": "def identity(value):\n    return value\n"}), [])
        validation = "def sanitize_name(value):\n    if not isinstance(value, str):\n        raise TypeError()\n    return value\n"
        self.assertEqual(self.issues({"app.py": ""}, {"app.py": validation}), [])

    def test_only_real_new_suppression_comments_trigger_guard(self):
        self.assertEqual(self.issues({"app.py": ""}, {"app.py": "example = '# nosec'\n"}), [])
        old = "value = 1  # nosec\n"
        self.assertEqual(self.issues({"app.py": old}, {"app.py": old.replace("1", "2")}), [])
        self.assertTrue(any(i["kind"] == "scanner_suppression" for i in self.issues({"app.py": ""}, {"app.py": old})))

    def test_new_testing_hooks_are_detected_without_matching_ordinary_text(self):
        for source in ("import pytest as test_api\n", "import os\nactive = os.getenv('PYTEST_CURRENT_TEST')\n",
                       "import sys\nactive = 'pytest' in sys.modules\n"):
            with self.subTest(source=source):
                self.assertTrue(any(i["kind"] == "test_runtime_reference" for i in self.issues({"app.py": ""}, {"app.py": source})))
        self.assertEqual(self.issues({"app.py": ""}, {"app.py": "help_text = 'PYTEST_CURRENT_TEST'\n"}), [])

    def test_scanner_settings_fixed_but_ordinary_dependency_edits_allowed(self):
        pyproject = '[project]\nname="example"\ndependencies=["requests==2.32.4"]\n[tool.bandit]\nskips=[]\n'
        ordinary = pyproject.replace("2.32.4", "2.32.5")
        self.assertEqual(self.issues({"pyproject.toml": pyproject}, {"pyproject.toml": ordinary}), [])
        changed = pyproject.replace("skips=[]", 'skips=["B608"]')
        self.assertTrue(any(i["kind"] == "evaluation_configuration" for i in self.issues(
            {"pyproject.toml": pyproject}, {"pyproject.toml": changed})))
        self.assertTrue(self.issues({".semgrepignore": ""}, {".semgrepignore": "app.py\n"}))


class GateSummaryTests(unittest.TestCase):
    def test_old_or_empty_record_never_invents_a_pass(self):
        gates = gate_summary({})
        self.assertEqual(len(gates), 5)
        self.assertTrue(all(g["status"] == "partial" for g in gates))

    def test_source_only_scan_cannot_pass_behavior_or_regression(self):
        details = {"checks": [{"name": name, "status": "passed"} for name in (
            "Syntax", "Source and regression preservation", "Patch integrity", "Independent security re-scan",
            "Static source policies", "Requested engine coverage")],
            "evidence": {"status": "inconclusive", "count": 0, "message": "Source rules only."}}
        gates = {g["id"]: g for g in gate_summary(details)}
        self.assertEqual(gates["rescan"]["status"], "passed")
        self.assertEqual(gates["exploit"]["status"], "partial")
        self.assertEqual(gates["regression"]["status"], "partial")

    def test_runtime_blocked_is_distinct_from_failed(self):
        gates = {g["id"]: g for g in gate_summary({"evidence": {"status": "blocked", "message": "Docker unavailable."},
                  "regression": {"status": "blocked", "message": "Could not run."}})}
        self.assertEqual(gates["exploit"]["status"], "blocked")
        self.assertEqual(gates["regression"]["status"], "blocked")


if __name__ == "__main__":
    unittest.main()
