"""Regression tests for cleanup errors overriding real Semgrep scan results.

Windows sharing/permission failures are injected at shutil.rmtree rather than
changing os.name. Actual Windows process/handle behavior still needs a native
Windows run; these tests exercise the adapter's failure semantics everywhere.
"""
import json
import os
import shutil
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from app.engines import tools


class SemgrepWindowsCleanupTests(unittest.TestCase):
    def setUp(self):
        self.workspaces = []
        self.real_rmtree = shutil.rmtree
        self.files = {"calculator.py": "def calculate(value):\n    return eval(value)\n"}
        self.invocations = []

    def tearDown(self):
        for workspace in self.workspaces:
            self.real_rmtree(workspace, ignore_errors=True)

    def invoke(self, *, report_change=None, process_change=None, winerror=None,
               locked_item="workspace", invalid_json=None):
        def scan(command, **kwargs):
            self.invocations.append((command, kwargs))
            source = Path(command[-1])
            self.workspaces.append(source.parent)
            target = source / "calculator.py"
            report = {
                "version": "1.187.0",
                "results": [{
                    "check_id": "securecodeai.python-dangerous-eval",
                    "path": str(target), "start": {"line": 2, "col": 12},
                    "end": {"line": 2, "col": 23},
                    "extra": {"message": "Untrusted evaluation", "severity": "ERROR",
                              "metadata": {"cwe": "CWE-95"}, "lines": "return eval(value)"},
                }],
                "errors": [], "paths": {"scanned": [str(target)]},
            }
            if report_change:
                report_change(report)
            result = {"returncode": 0, "stdout": json.dumps(report), "stderr": "",
                      "timed_out": False, "truncated": False,
                      "output_incomplete": False}
            if invalid_json is not None:
                result["stdout"] = invalid_json
            if process_change:
                result.update(process_change)
            return result

        def remove(path, *args, **kwargs):
            if winerror is not None and Path(path) in self.workspaces:
                locked = Path(path)
                if locked_item == "log":
                    locked = locked / ".semgrep" / "semgrep.log"
                error = PermissionError(13, "Simulated Windows lock", str(locked))
                error.winerror = winerror
                raise error
            return self.real_rmtree(path, *args, **kwargs)

        with patch.object(tools, "_command", return_value=["semgrep"]), \
                patch.object(tools, "_run_bounded", side_effect=scan), \
                patch.object(tools.shutil, "rmtree", side_effect=remove):
            return tools.run_semgrep(self.files)

    def test_workspace_locks_preserve_findings_and_completed_status(self):
        for code in (5, 32, 33):
            with self.subTest(winerror=code):
                result = self.invoke(winerror=code)
                self.assertEqual(result["status"], "completed")
                self.assertEqual(len(result["findings"]), 1)
                self.assertEqual(result["findings"][0]["cwe"], "CWE-95")
                self.assertEqual(result["findings"][0]["file"], "calculator.py")
                self.assertEqual(result["details"]["cleanup"]["status"], "deferred")
                self.assertTrue(result["details"]["workspace_cleanup_deferred"])

    def test_locked_log_does_not_discard_scan(self):
        result = self.invoke(winerror=32, locked_item="log")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["details"]["cleanup"]["status"], "deferred")

    def test_unlocked_workspace_is_removed(self):
        result = self.invoke()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["details"]["cleanup"]["status"], "completed")
        self.assertFalse(result["details"]["workspace_cleanup_deferred"])
        self.assertTrue(self.workspaces)
        self.assertTrue(all(not p.exists() for p in self.workspaces))

    def test_valid_zero_findings_does_not_become_a_failure(self):
        result = self.invoke(report_change=lambda report: report.update(results=[]), winerror=32)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["details"]["cleanup"]["status"], "deferred")

    def test_scan_errors_stay_errors_and_findings_survive_cleanup(self):
        result = self.invoke(report_change=lambda report: report.update(
            errors=[{"type": "ParseError", "message": "Target failed parsing"}]), winerror=32)
        self.assertEqual(result["status"], "error")
        self.assertEqual(len(result["findings"]), 1)
        self.assertTrue(result["details"]["errors"])
        self.assertEqual(result["details"]["cleanup"]["status"], "deferred")

    def test_zero_findings_with_scan_errors_is_not_clean(self):
        result = self.invoke(report_change=lambda report: report.update(
            results=[], errors=[{"type": "Timeout", "message": "Rule timed out"}]), winerror=32)
        self.assertEqual(result["status"], "error")

    def test_invalid_json_stays_error_despite_cleanup_lock(self):
        for stdout in ("", "not json", "[]", "null", '{"results": [], "errors": []}'):
            with self.subTest(stdout=stdout):
                result = self.invoke(invalid_json=stdout, winerror=32)
                self.assertEqual(result["status"], "error")

    def test_missing_report_fields_are_not_clean(self):
        for key in ("results", "errors", "paths"):
            with self.subTest(key=key):
                result = self.invoke(report_change=lambda report: report.pop(key), winerror=32)
                self.assertEqual(result["status"], "error")

    def test_malformed_report_records_return_error_instead_of_crashing(self):
        malformed = ({"results": [None]}, {"results": "wrong type"},
                     {"errors": [None]}, {"errors": "wrong type"},
                     {"paths": None}, {"paths": {"scanned": [None]}})
        for change in malformed:
            with self.subTest(change=change):
                result = self.invoke(report_change=lambda report: report.update(change), winerror=32)
                self.assertEqual(result["status"], "error")

    def test_unscanned_target_is_not_clean(self):
        result = self.invoke(report_change=lambda report: report.update(paths={"scanned": []}), winerror=32)
        self.assertEqual(result["status"], "error")

    def test_timeout_truncation_and_exit_failure_stay_errors(self):
        for process_change in ({"timed_out": True}, {"truncated": True},
                               {"output_incomplete": True}, {"returncode": 2},
                               {"returncode": None}):
            with self.subTest(process=process_change):
                result = self.invoke(process_change=process_change, winerror=32)
                self.assertEqual(result["status"], "error")

    def test_scanner_avoids_log_handle_and_temporary_working_directory(self):
        self.assertEqual(self.invoke()["status"], "completed")
        command, kwargs = self.invocations[-1]
        workspace = self.workspaces[-1]
        self.assertEqual(kwargs["env"]["SEMGREP_LOG_FILE"], os.devnull)
        self.assertFalse(Path(kwargs["cwd"]).resolve().is_relative_to(workspace.resolve()))
        self.assertTrue(Path(command[-1]).is_absolute())

    def test_later_scan_retries_only_finished_deferred_workspaces(self):
        with patch.object(tools, "_DEFERRED_SEMGREP_DIRECTORIES", set()):
            active = tools._SemgrepWorkspace()
            with active:
                self.assertEqual(self.invoke(winerror=32)["status"], "completed")
                deferred = self.workspaces[-1]
                self.assertTrue(deferred.exists())
                self.assertEqual(self.invoke()["status"], "completed")
                self.assertFalse(deferred.exists())
                self.assertTrue(active.path.exists())
                self.assertEqual(active.cleanup_status, "pending")
            self.assertFalse(active.path.exists())

    def test_source_staging_permission_error_stays_error(self):
        with patch.object(tools, "_command", return_value=["semgrep"]), \
                patch.object(tools, "_safe_write", side_effect=PermissionError("Cannot stage source")), \
                patch.object(tools, "_run_bounded") as process:
            result = tools.run_semgrep(self.files)
        self.assertEqual(result["status"], "error")
        process.assert_not_called()

    def test_workspace_creation_permission_error_stays_error(self):
        with patch.object(tools, "_command", return_value=["semgrep"]), \
                patch.object(tools.tempfile, "mkdtemp", side_effect=PermissionError("Cannot create directory")), \
                patch.object(tools, "_run_bounded") as process:
            result = tools.run_semgrep(self.files)
        self.assertEqual(result["status"], "error")
        process.assert_not_called()


class SemgrepCommandTests(unittest.TestCase):
    def test_importable_semgrep_uses_supported_python_entrypoint(self):
        with patch.object(tools.importlib.util, "find_spec", return_value=object()), \
                patch.object(tools.shutil, "which", return_value=None):
            command = tools._command("semgrep", "semgrep")
        self.assertEqual(command, [sys.executable, "-m", "semgrep.console_scripts.pysemgrep"])

    def test_external_semgrep_executable_remains_supported(self):
        with patch.object(tools.importlib.util, "find_spec", return_value=None), \
                patch.object(tools.shutil, "which", side_effect=lambda name: "/scanner/semgrep" if name == "semgrep" else None):
            command = tools._command("semgrep", "semgrep")
        self.assertEqual(command, ["/scanner/semgrep"])

    def test_missing_semgrep_is_unavailable(self):
        with patch.object(tools.importlib.util, "find_spec", return_value=None), \
                patch.object(tools.shutil, "which", return_value=None):
            self.assertIsNone(tools._command("semgrep", "semgrep"))
