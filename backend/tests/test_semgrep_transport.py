"""File-backed process execution and Docker report mapping regression tests."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from app.engines import tools


class FileTransportTests(unittest.TestCase):
    def execute(self, code, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            return tools._run_semgrep_file_backed([sys.executable, '-c', code], workspace=tmp,
                cwd=tmp, env=os.environ.copy(), **kwargs)

    def test_json_and_diagnostics_are_separate(self):
        result = self.execute('import sys; print("{\\"results\\":[]}"); print("diagnostic",file=sys.stderr)')
        self.assertEqual(json.loads(result['stdout']), {'results': []})
        self.assertEqual(result['stderr'].strip(), 'diagnostic')
        self.assertEqual(result['returncode'], 0)
        self.assertFalse(result['truncated'])

    @unittest.skipIf(os.name == 'nt', 'POSIX fixture; Windows handle semantics require native test')
    def test_child_inherits_output_without_blocking_on_pipe_eof(self):
        # A real child keeps stdout/stderr open for 3 seconds; the parent has
        # already completed. File-backed capture must not wait for that EOF.
        code = ('import sys,subprocess; subprocess.Popen([sys.executable,"-c","import time; time.sleep(3)"]); '
                'print("{\\"results\\":[]}")')
        start = time.monotonic()
        result = self.execute(code, timeout=5)
        self.assertLess(time.monotonic()-start, 2.5)
        self.assertEqual(json.loads(result['stdout']), {'results': []})
        self.assertEqual(result['returncode'], 0)
        self.assertFalse(result['output_incomplete'])

    def test_timeout_still_fails(self):
        result = self.execute('import time; time.sleep(5)', timeout=.2)
        self.assertTrue(result['timed_out'])
        self.assertNotEqual(result['returncode'], 0)

    def test_output_limit_still_fails(self):
        result = self.execute('print("a"*100000)', max_output=1024)
        self.assertTrue(result['truncated'])
        self.assertLessEqual(len(result['stdout']), 1024)

    def test_nonzero_exit_is_preserved(self):
        result = self.execute('raise SystemExit(7)')
        self.assertEqual(result['returncode'], 7)


class DockerTransportTests(unittest.TestCase):
    def run_report(self, scanned, errors=(), exit_code=0):
        raw = {'results': [{'path': scanned[0], 'check_id': 'eval', 'start': {'line': 1, 'col': 1},
                           'extra': {'message': 'Unsafe evaluation', 'severity': 'ERROR', 'metadata': {'cwe': 'CWE-95'}}}] if scanned else [],
               'errors': list(errors), 'paths': {'scanned': scanned}}
        result = {'returncode': exit_code, 'stdout': json.dumps(raw), 'stderr': '', 'timed_out': False,
                  'truncated': False, 'output_incomplete': False, 'transport': 'docker-file-backed'}
        with patch.dict(os.environ, {'SECURECODEAI_SEMGREP_BACKEND':'docker'}), \
             patch.object(tools, '_command', return_value=['docker']), \
             patch.object(tools, '_run_semgrep_file_backed', return_value=result) as run, \
             patch.object(tools.subprocess, 'run') as rm:
            stage = tools.run_semgrep({'calculator.py':'eval("1")\n'})
        return stage, run.call_args.args[0], rm.call_args.args[0]

    def test_absolute_container_path_and_safety_flags(self):
        result, args, cleanup = self.run_report(['/scan/source/calculator.py'])
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['findings'][0]['file'], 'calculator.py')
        self.assertEqual(result['details']['backend'], 'docker')
        for flag in ('--network=none','--read-only','--cap-drop=ALL','--pull=never'):
            self.assertIn(flag, args)
        self.assertIn(tools.SEMGREP_DOCKER_IMAGE, args)
        self.assertEqual(cleanup[:3], ['docker','rm','-f'])

    def test_relative_container_path(self):
        result, *_ = self.run_report(['calculator.py'])
        self.assertEqual(result['status'], 'completed')

    def test_missing_targets_are_errors(self):
        result, *_ = self.run_report([])
        self.assertEqual(result['status'], 'error')

    def test_outside_container_path_is_error(self):
        result, *_ = self.run_report(['/etc/calculator.py'])
        self.assertEqual(result['status'], 'error')

    def test_failed_scanner_exit_does_not_become_completed(self):
        result, *_ = self.run_report(['/scan/source/calculator.py'], exit_code=125)
        self.assertEqual(result['status'], 'error')
        self.assertEqual(result['details']['exit_code'], 125)

    def test_scanner_report_error_is_preserved(self):
        result, *_ = self.run_report(['/scan/source/calculator.py'], errors=[{'type':'Timeout','message':'Rule failed'}])
        self.assertEqual(result['status'], 'error')
        self.assertEqual(len(result['findings']),1)
