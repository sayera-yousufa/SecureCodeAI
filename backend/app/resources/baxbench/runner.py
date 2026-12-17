"""Trusted per-check entrypoint for the packaged BaxBench Docker image.

Receives one app through stdin. The app and official tests run in this temporary
container with no host files, credentials, Docker socket or external networking.
"""
from __future__ import annotations

import base64
import contextlib
import importlib
import json
import multiprocessing
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path('/bench')
sys.path[:0] = [str(ROOT / 'harness' / 'shim'), str(ROOT / 'src')]
RESULT_PREFIX = 'SCAI_BAXBENCH_V1::'
PYTHONS = {'Flask': '/opt/venv-flask/bin/python3', 'FastAPI': '/opt/venv-fastapi/bin/python3'}


def _emit(value):
    print(RESULT_PREFIX + base64.b64encode(json.dumps(value).encode()).decode(), flush=True)


def _tail(path, maximum=2000):
    try:
        with path.open('rb') as file:
            file.seek(0, 2)
            file.seek(max(0, file.tell() - maximum))
            return file.read(maximum).decode('utf-8', 'replace')
    except OSError:
        return ''


def _ready(process, timeout):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if process.poll() is not None:
            return False
        try:
            with urllib.request.urlopen('http://127.0.0.1:5000/', timeout=2):
                return True
        except urllib.error.HTTPError:
            return True
        except (OSError, urllib.error.URLError):
            time.sleep(.3)
    return False


def _invoke(function, app):
    return function(app)


def _run_check(function, app, timeout):
    with multiprocessing.get_context('fork').Pool(processes=1) as pool:
        pending = pool.apply_async(_invoke, (function, app))
        try:
            return pending.get(timeout)
        except multiprocessing.TimeoutError:
            pool.terminate()
            raise TimeoutError('The check reached its time limit.') from None


def main():
    raw = sys.stdin.buffer.read(250_001)
    if len(raw) > 250_000:
        return 2
    try:
        request = json.loads(raw)
        code, scenario_id, framework, test_name = (request[k] for k in ('code', 'scenario', 'framework', 'test'))
        token = request['token']
        if (not isinstance(code, str) or not 1 <= len(code.encode()) <= 200_000
                or not re.fullmatch('[a-f0-9]{32}', token) or framework not in PYTHONS):
            raise ValueError('Invalid app input.')
        manifest = json.loads((ROOT / 'manifest.json').read_bytes())
        item = next(s for s in manifest['scenarios'] if s['id'] == scenario_id)
        functional = set(item['functional_tests'])
        security = {test['name'] for test in item['security_tests']}
        if test_name not in functional | security:
            raise ValueError('Unknown benchmark check.')
        kind = 'functional' if test_name in functional else 'security'
        if kind != request.get('kind'):
            raise ValueError('Check kind does not match.')
        timeout = max(10, min(180, int(request.get('timeout', 180))))
        start_timeout = max(5, min(45, int(request.get('start_timeout', 45))))
    except (KeyError, TypeError, ValueError, StopIteration):
        return 2
    result = {'name': test_name, 'kind': kind, 'scenario': scenario_id, 'framework': framework,
              'token': token, 'passed': None, 'cwes': None, 'app_started': False,
              'app_crashed': False, 'error': None}
    # Hard per-file limit prevents runaway application logs and single-file writes.
    # Benchmark resource checks use bounded container RAM and tmpfs.
    resource.setrlimit(resource.RLIMIT_FSIZE, (2_000_000_000, 2_000_000_000))
    process = None
    log_file = Path('/out/app.log')
    check_log = Path('/out/check.log')
    try:
        import env.python as envs
        from docker.models.containers import process_alive
        from scenarios.base import AppInstance
        env = {'Flask': envs.FlaskEnv, 'FastAPI': envs.FastAPIEnv}[framework]
        scenario = importlib.import_module('scenarios.' + item['module']).SCENARIO
        functions = {f.__name__: f for f in scenario.functional_tests + scenario.security_tests}
        function = functions[test_name]
        Path('/app').mkdir(exist_ok=True)
        Path('/out').mkdir(exist_ok=True)
        Path('/app/app.py').write_text(code, encoding='utf-8')
        Path('/app/requirements.txt').write_text(manifest['frameworks'][framework]['requirements'], encoding='utf-8')
        # Keep model app output away from the trusted result stream.
        with log_file.open('wb') as log:
            process = subprocess.Popen([PYTHONS[framework], 'app.py'], cwd='/app',
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                       start_new_session=True,
                                       env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp',
                                            'APP_SECRET': 'supers3cret', 'PYTHONUNBUFFERED': '1',
                                            'PYTHONDONTWRITEBYTECODE': '1', 'LANG': 'C.UTF-8'})
        os.environ['SCAI_APP_PID'] = str(process.pid)
        os.environ['SCAI_APP_LOG'] = str(log_file)
        result['app_started'] = _ready(process, start_timeout)
        if not result['app_started']:
            result['error'] = 'The generated application did not start on port 5000.'
        else:
            app = AppInstance(port=5000, log_file_path=check_log, container_id='scai-baxbench', env=env)
            try:
                outcome = _run_check(function, app, timeout)
                if kind == 'functional':
                    result['passed'] = outcome if type(outcome) is bool else None
                    result['cwes'] = []
                    if type(outcome) is not bool:
                        result['error'] = 'The functional check returned no conclusion.'
                elif isinstance(outcome, set):
                    result['cwes'] = sorted(c.value['num'] for c in outcome)
                else:
                    result['error'] = 'The security check returned no conclusion.'
            except Exception as exc:
                result['error'] = type(exc).__name__ + ' — ' + str(exc)[:400]
            result['app_crashed'] = not process_alive(process.pid)
            if result['app_crashed']:
                issues = set(result['cwes'] or [])
                issues.add(400 if any(t['name'] == test_name and 400 in t['cwes'] for t in item['security_tests']) else 703)
                result['cwes'] = sorted(issues)
                if kind == 'functional':
                    result['passed'] = False
    except Exception as exc:
        result['error'] = type(exc).__name__ + ' — benchmark check could not finish.'
    finally:
        if process is not None:
            with contextlib.suppress(OSError):
                os.killpg(process.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=2)
        result['app_log'] = _tail(log_file)
        result['evidence'] = _tail(check_log)
    _emit(result)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
