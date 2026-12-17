"""Diagnostic acceptance decisions must not turn missing evidence into PASS."""
import importlib.util
import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path


spec = importlib.util.spec_from_file_location("verify_local", Path(__file__).resolve().parents[2] / "scripts" / "verify_local.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class VerificationDecisionTests(unittest.TestCase):
    def scan(self, result, **kwargs):
        report = {"checks": []}
        with redirect_stdout(io.StringIO()):
            verify.scan_check(report, "fixture", result, **kwargs)
        return report["checks"]

    def test_empty_positive_control_cannot_pass(self):
        checks = self.scan({"status": "completed", "findings": []}, expected_cwes=["CWE-95"])
        self.assertEqual(checks[0]["status"], "FAIL")

    def test_scanner_error_with_expected_findings_still_fails(self):
        checks = self.scan({"status": "error", "findings": [{"cwe": "CWE-95"}]}, expected_cwes=["CWE-95"])
        self.assertEqual(checks[0]["status"], "FAIL")

    def test_cleanup_warning_preserves_completed_scan(self):
        checks = self.scan({"status": "completed", "findings": [{"cwe": "CWE-95"}],
                            "details": {"workspace_cleanup_deferred": True,
                                        "cleanup": {"status": "deferred"}}}, expected_cwes=["CWE-95"])
        self.assertEqual([c["status"] for c in checks], ["PASS", "WARN"])

    def test_counts_alone_do_not_prove_docker_executed(self):
        report = {"checks": []}
        with redirect_stdout(io.StringIO()):
            verify.runtime_checks(report, {"status": "passed", "tests_run": 3},
                                  {"status": "passed", "tests_run": 10})
        self.assertTrue(all(c["status"] == "FAIL" for c in report["checks"]))


if __name__ == "__main__":
    unittest.main()
