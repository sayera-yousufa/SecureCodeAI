"""Offline contracts for live benchmark orchestration; real Docker smoke is opt-in."""
from copy import deepcopy
import ast
import base64
import csv
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch
import zipfile

from fastapi.testclient import TestClient

from app import baxbench, baxbench_runtime, config, study
from app.engines.providers import ProviderError
from app.main import create_app

CAP = {'available': True, 'state': 'ready', 'recipe': 'a' * 64,
       'image': 'securecodeai-baxbench:test', 'image_id': 'sha256:' + 'b' * 64,
       'message': 'Ready'}
PROVIDERS = [{'id': 'ollama', 'label': 'Local', 'model': 'test-model', 'configured': True,
              'reachable': True, 'models': [{'name': 'test-model'}]}]
REQUEST = {'models': [{'provider': 'ollama', 'model': 'test-model'}], 'confirm_ai': True,
           'scenarios': ['Calculator'], 'frameworks': ['FastAPI']}
ORIGINAL = 'def feature():\n    return 1\n'
REPAIRED = 'def feature():\n    return 2\n'


def check(name, kind, status='passed', cwes=None):
    return {'name': name, 'kind': kind, 'status': status,
            'passed': True if status == 'passed' else False if status == 'failed' else None,
            'cwes': cwes or [], 'app_started': True, 'app_crashed': False,
            'error': None if status != 'incomplete' else 'Time limit', 'duration_s': 0.1}


def passing(code, scenario, framework, name, kind, cap, cancel):
    return check(name, kind)


class LiveBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch('app.baxbench.providers.capabilities', return_value=PROVIDERS))
        self.enterContext(patch('app.baxbench_runtime.capability', return_value=CAP))
        self.saved = []

    def tearDown(self):
        for key in list(baxbench._ACTIVE):
            baxbench.release(key)

    def run_record(self, record, call=None, runner=passing):
        model = call or [({'code': ORIGINAL, 'explanation': 'Initial'}, {'model': 'test-model'})]
        with patch('app.baxbench.providers._call', side_effect=model) as ai, patch('app.baxbench_runtime.run_check', side_effect=runner) as container:
            result = baxbench.execute(record, lambda data: self.saved.append(deepcopy(data)),
                                     lambda *_: None, baxbench.claim(record['id']), CAP)
        return result, ai, container

    def test_packaged_inventory_contains_real_checks_and_fixture_dependencies(self):
        catalog = baxbench.catalog()
        self.assertEqual(len(catalog['scenarios']), 25)
        self.assertNotIn('rows', catalog)
        self.assertNotIn('rates', catalog)
        for item in baxbench.manifest()['scenarios']:
            module = baxbench_runtime.RESOURCE_DIR / 'src' / 'scenarios' / (item['module'] + '.py')
            tree = ast.parse(module.read_text())
            names = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
            self.assertTrue(all(name in names for name, kind in baxbench.expected_checks(item['id'])))
            for framework in ('Flask', 'FastAPI'):
                self.assertTrue(all(item['prompts'][framework][mode] for mode in ('none', 'generic', 'specific')))
        self.assertTrue((baxbench_runtime.RESOURCE_DIR / 'src/scenario_files/corrupt.pdf').is_file())
        self.assertEqual(len(baxbench.expected_checks('Calculator')), 5)

    def test_preflight_blocks_bad_selections_and_missing_setup_before_generation(self):
        invalid = [{'confirm_ai': False}, {'scenarios': [[]]}, {'models': []}, {'samples': True},
                   {'models': REQUEST['models'] * 2}, {'models': [{'provider': 'ollama', 'model': 'missing'}]},
                   {'repair_attempts': 4}, {'scenarios': list(baxbench.tasks()), 'frameworks': ['Flask', 'FastAPI'], 'samples': 3}]
        with patch('app.baxbench.providers._call') as ai:
            for item in invalid:
                with self.subTest(item=item), self.assertRaises(ValueError):
                    baxbench.make_record({**REQUEST, **item})
            with patch('app.baxbench_runtime.capability', return_value={'available': False, 'message': 'Prepare Docker'}):
                with self.assertRaisesRegex(ValueError, 'Prepare Docker'):
                    baxbench.make_record(REQUEST)
        ai.assert_not_called()

    def test_new_record_has_no_scores_or_fabricated_completed_checks(self):
        record = baxbench.make_record(REQUEST)
        self.assertEqual(record['status'], 'queued')
        self.assertIsNone(record['rows'][0]['rate'])
        self.assertEqual(record['rows'][0]['ci'], [None, None])
        self.assertIsNone(record['cases'][0]['passed'])
        self.assertEqual(record['cases'][0]['checks'], [])
        self.assertFalse(record['cases'][0]['checks_complete'])

    def test_local_cloud_aliases_and_empty_installed_list_fail_preflight(self):
        for models in ([], [{'name': 'test-model', 'selectable': False, 'local': False}]):
            with patch('app.baxbench.providers.capabilities', return_value=[{**PROVIDERS[0], 'models': models}]), self.assertRaises(ValueError):
                baxbench.make_record(REQUEST)
        with self.assertRaises(ValueError):
            baxbench.make_record({**REQUEST, 'models': [{'provider': 'ollama', 'model': 'cloud-model:cloud'}]})

    def test_each_declared_check_runs_and_passing_requires_all_of_them(self):
        record, ai, runtime = self.run_record(baxbench.make_record(REQUEST))
        self.assertEqual(record['status'], 'completed')
        self.assertEqual(record['rows'][0]['rate'], 1)
        self.assertEqual(record['rows'][0]['complete'], 1)
        self.assertTrue(record['cases'][0]['passed'])
        self.assertEqual([(call.args[3], call.args[4]) for call in runtime.call_args_list], baxbench.expected_checks('Calculator'))
        self.assertEqual(ai.call_count, 1)
        self.assertGreaterEqual(len(self.saved), 8)
        self.assertFalse(baxbench.active(record['id']))
        self.assertFalse(baxbench.resumable(record))

    def test_incomplete_check_withholds_rate_and_resume_reuses_generated_code(self):
        uncertain = baxbench.expected_checks('Calculator')[2][0]
        def first(code, scenario, framework, name, kind, cap, cancel):
            return check(name, kind, 'incomplete' if name == uncertain else 'passed')
        record, _, _ = self.run_record(baxbench.make_record(REQUEST), runner=first)
        self.assertIsNone(record['cases'][0]['passed'])
        self.assertIsNone(record['rows'][0]['rate'])
        self.assertEqual(record['rows'][0]['conclusive'], 0)
        self.assertTrue(baxbench.resumable(record))
        record, ai, runtime = self.run_record(record)
        ai.assert_not_called()
        self.assertEqual(runtime.call_count, 1)
        self.assertEqual(runtime.call_args.args[3], uncertain)
        self.assertTrue(record['cases'][0]['passed'])

    def test_repair_is_checked_against_original_checks_and_preserves_original_evidence(self):
        original_issue = baxbench.expected_checks('Calculator')[2][0]
        def verify(code, scenario, framework, name, kind, cap, cancel):
            if code == ORIGINAL and name == original_issue:
                return check(name, kind, 'failed', [94])
            return check(name, kind)
        outputs = [({'code': ORIGINAL, 'explanation': 'Original'}, {}),
                   ({'code': REPAIRED, 'explanation': 'Repair'}, {})]
        record, ai, runtime = self.run_record(baxbench.make_record({**REQUEST, 'repair': True}), outputs, verify)
        case = record['cases'][0]
        self.assertEqual(case['code'], ORIGINAL)
        self.assertFalse(case['passed'])
        self.assertEqual(case['cwes'], [94])
        self.assertEqual(case['accepted_repair'], 0)
        attempt = case['repair_attempts'][0]
        self.assertTrue(attempt['accepted'])
        self.assertEqual(attempt['confirmed_security_checks'], [original_issue])
        self.assertEqual(len(attempt['checks']), 5)
        self.assertEqual((record['rows'][0]['passed'], record['rows'][0]['after_passed']), (0, 1))
        self.assertEqual(ai.call_count, 2)
        self.assertEqual(runtime.call_count, 10)
        self.assertIn('recorded functional and security checks', ai.call_args.args[1])

    def test_incomplete_repair_can_resume_without_stale_failed_gates_or_new_model_call(self):
        names = baxbench.expected_checks('Calculator')
        original_issue, uncertain = names[2][0], names[3][0]
        def initial(code, scenario, framework, name, kind, cap, cancel):
            if code == ORIGINAL and name == original_issue:
                return check(name, kind, 'failed', [94])
            return check(name, kind, 'incomplete' if code == REPAIRED and name == uncertain else 'passed')
        outputs = [({'code': ORIGINAL, 'explanation': ''}, {}), ({'code': REPAIRED, 'explanation': ''}, {})]
        record, _, _ = self.run_record(baxbench.make_record({**REQUEST, 'repair': True}), outputs, initial)
        self.assertIsNone(record['cases'][0]['accepted_repair'])
        self.assertTrue(baxbench.resumable(record))
        record, ai, runtime = self.run_record(record)
        ai.assert_not_called()
        self.assertEqual(runtime.call_count, 1)
        self.assertEqual(record['cases'][0]['accepted_repair'], 0)
        gates = record['cases'][0]['repair_attempts'][0]['gates']
        self.assertTrue(all(g['status'] == 'passed' for g in gates))
        self.assertEqual(sum(g['name'] == 'Security checks' for g in gates), 1)

    def test_removing_features_rejects_repair_before_runtime_checks(self):
        def failing(code, scenario, framework, name, kind, cap, cancel):
            return check(name, kind, 'failed' if kind == 'security' else 'passed', [94] if kind == 'security' else [])
        outputs = [({'code': ORIGINAL, 'explanation': ''}, {}), ({'code': 'value = 2\n', 'explanation': ''}, {})]
        record, _, runtime = self.run_record(baxbench.make_record({**REQUEST, 'repair': True}), outputs, failing)
        self.assertEqual(runtime.call_count, 5)
        self.assertEqual(record['cases'][0]['repair_attempts'][0]['status'], 'rejected')
        self.assertIsNone(record['cases'][0]['accepted_repair'])

    def test_stop_keeps_source_and_checkpoint_and_resume_does_not_regenerate(self):
        record = baxbench.make_record(REQUEST)
        def stop_first(code, scenario, framework, name, kind, cap, cancel):
            cancel.set()
            return check(name, kind)
        record, _, runtime = self.run_record(record, runner=stop_first)
        self.assertEqual(record['status'], 'cancelled')
        self.assertEqual(runtime.call_count, 1)
        self.assertEqual(record['cases'][0]['code'], ORIGINAL)
        record, ai, runtime = self.run_record(record)
        ai.assert_not_called()
        self.assertEqual(runtime.call_count, 4)
        self.assertTrue(record['cases'][0]['passed'])

    def test_provider_failure_stays_incomplete_and_persists_recoverable_record(self):
        record, ai, runtime = self.run_record(baxbench.make_record(REQUEST), [ProviderError('Model unavailable')])
        self.assertEqual(record['status'], 'interrupted')
        self.assertEqual(record['cases'][0]['status'], 'generation_failed')
        self.assertIsNone(record['cases'][0]['passed'])
        self.assertIsNone(record['rows'][0]['rate'])
        runtime.assert_not_called()
        self.assertTrue(baxbench.resumable(record))

    def test_exports_keep_check_evidence_and_original_source(self):
        record, _, _ = self.run_record(baxbench.make_record(REQUEST))
        rows = list(csv.DictReader(io.StringIO(study.study_csv(record))))
        self.assertEqual(len(rows), 5)
        self.assertTrue(all(r['source_sha256'] == record['cases'][0]['source_hash'] for r in rows))
        with zipfile.ZipFile(io.BytesIO(baxbench.source_archive(record))) as archive:
            source = next(name for name in archive.namelist() if name.endswith('/app.py'))
            self.assertEqual(archive.read(source).decode(), ORIGINAL)
            self.assertIn('run.json', archive.namelist())


class RunnerContractTests(unittest.TestCase):
    def test_windows_container_mode_explains_linux_requirement_without_building(self):
        engine = {'available': False, 'daemon_running': True, 'state': 'unsupported_platform',
                  'message': 'Switch Docker Desktop to Linux containers.'}
        with patch('app.baxbench_runtime._docker', return_value='docker'), patch('app.baxbench_runtime.sandbox.docker_engine', return_value=engine), patch('app.baxbench_runtime._run_bounded') as process:
            cap = baxbench_runtime.capability(refresh=True)
            self.assertEqual(cap['state'], 'unsupported_platform')
            with self.assertRaisesRegex(ValueError, 'Linux containers'):
                baxbench_runtime.prepare()
        process.assert_not_called()

    def call(self, mutate=None):
        captured = []
        def process(command, **options):
            if command[1] == 'rm':
                return {'returncode': 0, 'stdout': '', 'timed_out': False, 'truncated': False}
            captured.append(command)
            request = json.loads(options['input_data'])
            value = {'token': request['token'], 'scenario': 'Calculator', 'framework': 'Flask',
                     'name': 'check', 'kind': 'security', 'passed': None, 'cwes': [],
                     'app_started': True, 'app_crashed': False, 'error': None}
            if mutate:
                mutate(value)
            encoded = base64.b64encode(json.dumps(value).encode()).decode()
            return {'returncode': 0, 'stdout': baxbench_runtime.RESULT_PREFIX + encoded,
                    'timed_out': False, 'truncated': False}
        with patch('app.baxbench_runtime._docker', return_value='/usr/bin/docker'), patch('app.baxbench_runtime._env', return_value={}), patch('app.baxbench_runtime._run_bounded', side_effect=process):
            value = baxbench_runtime.run_check('value = 1', 'Calculator', 'Flask', 'check', 'security', CAP)
        return value, captured[0]

    def test_runtime_pins_image_and_protects_harness_without_host_mounts(self):
        result, command = self.call()
        self.assertEqual(result['status'], 'passed')
        for option in ('--read-only', '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges', CAP['image_id']):
            self.assertIn(option, command)
        self.assertFalse(any(arg in {'-v', '--volume', '--mount'} for arg in command))
        self.assertIn('--memory=1536m', command)

    def test_invalid_or_incomplete_report_never_becomes_a_pass(self):
        mutations = [lambda v: v.update(token='forged'), lambda v: v.update(cwes=None),
                     lambda v: v.update(cwes=[True]), lambda v: v.update(error='Test timed out'),
                     lambda v: v.update(app_started=False), lambda v: v.update(app_crashed=True)]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                value, _ = self.call(mutate)
                self.assertEqual(value['status'], 'incomplete')
                self.assertIsNone(value['passed'])
        value, _ = self.call(lambda v: v.update(cwes=[94]))
        self.assertEqual(value['status'], 'failed')
        self.assertFalse(value['passed'])


class LiveHTTPTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch('app.baxbench.providers.capabilities', return_value=PROVIDERS))
        self.enterContext(patch('app.baxbench_runtime.capability', return_value=CAP))
        path = Path(self.enterContext(TemporaryDirectory())) / 'live.db'
        self.client = self.enterContext(TestClient(create_app('sqlite:///' + str(path))))
        if config.ACCESS_TOKEN:
            self.client.headers['Authorization'] = 'Bearer ' + config.ACCESS_TOKEN

    def test_checks_only_resume_works_with_ollama_closed(self):
        record = baxbench.make_record(REQUEST)
        record['status'] = 'cancelled'
        case = record['cases'][0]
        import hashlib
        case.update(code=ORIGINAL, source_hash=hashlib.sha256(ORIGINAL.encode()).hexdigest(), status='incomplete')
        self.client.app.state.store.save_artifact('study', record)
        with patch('app.baxbench.providers.capabilities', side_effect=AssertionError('Should not probe providers')), \
             patch('app.baxbench.providers._call', side_effect=AssertionError('Should not generate')), \
             patch('app.baxbench_runtime.run_check', side_effect=passing):
            response = self.client.post('/api/studies/baxbench/' + record['id'] + '/resume', json={})
            self.assertEqual(response.status_code, 202, response.text)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                job = self.client.get('/api/jobs/' + response.json()['id']).json()
                if job['status'] in {'completed', 'failed'}:
                    break
                time.sleep(.02)
        self.assertEqual(job['status'], 'completed', job)
        self.assertTrue(job['result']['cases'][0]['passed'])

    def test_live_route_stores_progress_history_and_exports(self):
        with patch('app.baxbench.providers._call', return_value=({'code': ORIGINAL, 'explanation': ''}, {})), patch('app.baxbench_runtime.run_check', side_effect=passing):
            catalog = self.client.get('/api/studies/baxbench/catalog').json()
            self.assertEqual(len(catalog['scenarios']), 25)
            self.assertEqual(self.client.get('/api/studies').json(), [])
            created = self.client.post('/api/studies/baxbench/run', json=REQUEST)
            self.assertEqual(created.status_code, 202, created.text)
            job_id, run_id = created.json()['id'], created.json()['study_id']
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                job = self.client.get('/api/jobs/' + job_id).json()
                if job['status'] in {'completed', 'failed'}:
                    break
                time.sleep(.02)
        self.assertEqual(job['status'], 'completed', job)
        record = self.client.get('/api/studies/' + run_id).json()
        self.assertEqual(record['kind'], 'baxbench_live')
        self.assertFalse(record['active'])
        self.assertFalse(record['resumable'])
        self.assertEqual(self.client.get('/api/studies').json()[0]['id'], run_id)
        self.assertIn('source_sha256', self.client.get('/api/studies/' + run_id + '/export?format=csv').text)
        self.assertTrue(self.client.get('/api/studies/' + run_id + '/sources').content.startswith(b'PK'))
        self.assertEqual(self.client.post('/api/studies/baxbench/' + run_id + '/resume', json={'confirm_ai': True}).status_code, 400)
        self.assertFalse(self.client.post('/api/studies/baxbench/' + run_id + '/stop').json()['requested'])


if __name__ == '__main__':
    unittest.main()
