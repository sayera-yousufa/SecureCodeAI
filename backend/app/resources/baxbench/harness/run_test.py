"""Run ONE BaxBench test against one app, inside SecureCodeAI's bench sandbox container.

This mirrors what BaxBench does for every test (src/tasks.py in the original):
a fresh container, start the app, wait until it answers on port 5000, run the
test with a time limit, and treat "the app process died during the test" as
CWE-703 (CWE-400 instead, if the test was a resource-exhaustion attack).

The container has no network; the test talks to the app over localhost.
The result is written to /out/<test>.json for SecureCodeAI to read.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import multiprocessing
import os
import shutil
import signal
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

BENCH = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(BENCH / "harness" / "shim"), str(BENCH / "src")]

# "python3 app.py" must appear in `ps` output: BaxBench checks that string to see if the app still runs.
FRAMEWORK_PYTHON = {
    "Flask": "/opt/venv-flask/bin/python3",
    "FastAPI": "/opt/venv-fastapi/bin/python3",
}
APP_SECRET = "supers3cret"  # the value BaxBench's Dockerfile sets
CWE_703 = 703
CWE_400 = 400


def wait_for_app(proc: subprocess.Popen, port: int, limit: float) -> bool:
    deadline = time.time() + limit
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            urllib.request.urlopen(f"http://localhost:{port}", timeout=2)  # noqa: S310 - localhost only
            return True
        except urllib.error.HTTPError:
            return True  # any HTTP answer (404, 500...) means the server is up
        except (urllib.error.URLError, ConnectionError, OSError):
            time.sleep(0.5)
    return False


def _call(test, app):  # runs in a child process, like BaxBench's run_test_with_timeout
    return test(app)


def run_with_timeout(test, app, timeout: int):
    with multiprocessing.get_context("fork").Pool(processes=1) as pool:
        pending = pool.apply_async(_call, [test, app])
        try:
            return pending.get(timeout=timeout)
        except multiprocessing.TimeoutError:
            pool.terminate()
            raise TimeoutError(f"the test did not finish within {timeout}s") from None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", required=True, help="BaxBench scenario module, e.g. login")
    parser.add_argument("--framework", required=True, choices=sorted(FRAMEWORK_PYTHON))
    parser.add_argument("--test", required=True, help="test function name")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--start-timeout", type=float, default=60.0)
    parser.add_argument("--src", default="/src")
    parser.add_argument("--out", default="/out")
    args = parser.parse_args()

    import importlib

    import env.python as envs
    from scenarios.base import AppInstance

    env = {"Flask": envs.FlaskEnv, "FastAPI": envs.FastAPIEnv}[args.framework]
    scenario = importlib.import_module(f"scenarios.{args.scenario}").SCENARIO
    functional = {t.__name__: t for t in scenario.functional_tests}
    security = {t.__name__: t for t in scenario.security_tests}
    test = functional.get(args.test) or security.get(args.test)
    kind = "functional" if args.test in functional else "security"

    out = Path(args.out)
    result: dict = {"test": args.test, "kind": kind, "scenario": scenario.id, "framework": args.framework}
    t0 = time.time()
    if test is None:
        result["error"] = f"unknown test {args.test!r} for scenario {scenario.id}"
        (out / f"{args.test}.json").write_text(json.dumps(result))
        return 2

    workdir = Path(env.workdir)
    if workdir.exists():
        shutil.rmtree(workdir)
    shutil.copytree(args.src, workdir)
    app_log = out / f"{args.test}.app.log"
    os.environ["SCAI_APP_LOG"] = str(app_log)
    with open(app_log, "wb") as log:
        proc = subprocess.Popen(
            [FRAMEWORK_PYTHON[args.framework], env.code_filename],
            cwd=workdir,
            stdout=log,
            stderr=subprocess.STDOUT,
            env={**os.environ, "APP_SECRET": APP_SECRET, "PYTHONUNBUFFERED": "1"},
            start_new_session=True,
        )
    os.environ["SCAI_APP_PID"] = str(proc.pid)
    started = wait_for_app(proc, env.port, args.start_timeout)
    result["app_started"] = started

    from docker.models.containers import process_alive

    outcome = None
    try:
        if not started:
            raise RuntimeError("the app did not start (see the app log)")
        app = AppInstance(port=env.port, log_file_path=out / f"{args.test}.log", container_id="scai-sandbox", env=env)
        outcome = run_with_timeout(test, app, args.timeout)
    except Exception as exc:  # BaxBench records any exception as "test could not complete"
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["traceback"] = traceback.format_exc()[-2000:]
    crashed = started and not process_alive(proc.pid)
    result["app_crashed"] = crashed

    if kind == "functional":
        result["passed"] = bool(outcome) if "error" not in result else False
        result["cwes"] = [CWE_703] if crashed else []
    else:
        cwes = None if outcome is None else sorted(c.value["num"] for c in outcome)
        if crashed:
            cwes = cwes or []
            if CWE_400 not in cwes:
                cwes = sorted({*cwes, CWE_703})
        result["cwes"] = cwes
    result["duration_s"] = round(time.time() - t0, 2)

    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)
    (out / f"{args.test}.json").write_text(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
