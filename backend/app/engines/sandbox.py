"""Fail-closed Docker execution. Source is streamed to tmpfs, never host-executed."""
from __future__ import annotations

import base64
import io
import json
import os
import re
import shutil
import sys
import tarfile
import threading
import time
import uuid
from pathlib import Path, PurePosixPath

from app import localsettings
from app.engines.tools import _run_bounded

_CACHE = {"time": 0.0, "key": None, "value": None}
_ENGINE_CACHE = {"time": 0.0, "key": None, "value": None}
_CACHE_LOCK = threading.Lock()
_ENGINE_PROBE_LOCK = threading.Lock()
_IMAGE_PROBE_LOCK = threading.Lock()
PREFIX = "SECURECODEAI_RESULT::"
_IMAGE_FORMAT = ('{"id":{{json .Id}},"os":{{json .Os}},'
                 '"runner":{{json (index .Config.Labels "org.securecodeai.runner")}}}')


def _docker_env():
    keys = ("PATH", "HOME", "USERPROFILE", "SystemRoot", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
            "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_CONFIG")
    return {k: v for k, v in os.environ.items() if k in keys}


def docker_executable():
    executable = shutil.which("docker")
    if executable:
        return executable
    # A running Windows terminal may have an older PATH after Desktop installs.
    # Only the standard Desktop locations are checked.
    candidates = []
    if sys.platform == "win32":
        for key in ("ProgramFiles", "ProgramW6432"):
            if os.getenv(key):
                candidates.append(Path(os.environ[key]) / "Docker/Docker/resources/bin/docker.exe")
    elif sys.platform == "darwin":
        candidates.append(Path("/Applications/Docker.app/Contents/Resources/bin/docker"))
    return next((str(p) for p in candidates if p.is_file() and os.access(p, os.X_OK)), None)


def _image():
    value = localsettings.sandbox_image()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/@:-]{0,240}", value):
        return None
    return value


def clear_capability_cache():
    with _CACHE_LOCK:
        for cache in (_CACHE, _ENGINE_CACHE):
            cache.update(time=0.0, key=None, value=None)


def _key(executable):
    return (executable, *(os.getenv(k) for k in (
        "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")))


def _cached(cache, key, refresh):
    with _CACHE_LOCK:
        if (cache["key"] == key and cache["value"] is not None and not refresh
                and time.monotonic() - cache["time"] < 5):
            return dict(cache["value"])
    return None


def _remember(cache, key, value):
    if value.get("state") != "checking":
        with _CACHE_LOCK:
            cache.update(time=time.monotonic(), key=key, value=dict(value))
    return value


def docker_engine(refresh=False):
    """Check the CLI and daemon without creating a container or pulling an image."""
    executable = docker_executable()
    if not executable:
        return {"available": False, "cli_available": False, "daemon_running": False, "state": "not_installed",
                "message": "SecureCodeAI cannot find the Docker command. Install Docker Desktop, or restart this app if you just installed it."}
    key = _key(executable)
    cached = _cached(_ENGINE_CACHE, key, refresh)
    if cached is not None:
        return cached
    if not _ENGINE_PROBE_LOCK.acquire(blocking=False):
        return {"available": False, "cli_available": True, "daemon_running": None, "state": "checking",
                "message": "Checking the Docker engine. Refresh in a moment."}
    common = {"available": False, "cli_available": True, "daemon_running": False}
    try:
        result = _run_bounded([executable, "version", "--format", "{{json .Server}}"],
                              timeout=3, env=_docker_env(), max_output=16000, merge_stderr=False)
        if result["returncode"] != 0 or result["timed_out"]:
            permission = any(text in result.get("stderr", "").lower()
                             for text in ("permission denied", "access is denied"))
            value = {**common, "state": "permission_denied" if permission else "daemon_stopped", "message":
                     "Docker is installed, but this app cannot access its engine. Check Docker permissions and restart SecureCodeAI."
                     if permission else
                     "Docker is installed, but its engine is not responding. Open Docker Desktop, wait until its engine is running, then refresh. Check the Docker context if it is already running."}
        elif result["truncated"]:
            value = {**common, "state": "diagnostic_error", "message": "Docker's status response was too large. Restart Docker Desktop and refresh."}
        else:
            server = json.loads(result["stdout"])
            if not isinstance(server, dict) or not isinstance(server.get("Os"), str):
                raise ValueError("No server status")
            linux = server["Os"].lower() == "linux"
            value = {**common, "available": linux, "daemon_running": True,
                     "state": "ready" if linux else "unsupported_platform", "server_os": server["Os"][:30],
                     "message": "Docker's Linux engine is running." if linux else
                     "Docker is running with Windows containers. Switch Docker Desktop to Linux containers, then refresh."}
        return _remember(_ENGINE_CACHE, key, value)
    except (OSError, ValueError, TypeError, RecursionError):
        return _remember(_ENGINE_CACHE, key, {**common, "state": "diagnostic_error",
                         "message": "Docker's engine status could not be read. Start Docker Desktop and check its status, then refresh."})
    finally:
        _ENGINE_PROBE_LOCK.release()


def _image_details(executable, image):
    result = _run_bounded([executable, "image", "inspect", "--format", _IMAGE_FORMAT, image],
                          timeout=3, env=_docker_env(), max_output=16000, merge_stderr=False)
    if result["timed_out"] or result["truncated"]:
        return "error", None
    if result["returncode"] != 0:
        missing = any(word in result.get("stderr", "").lower()
                      for word in ("no such image", "no such object", "not found"))
        return ("missing" if missing else "error"), None
    try:
        value = json.loads(result["stdout"])
        if (not isinstance(value, dict) or not isinstance(value.get("id"), str) or not value["id"]
                or value.get("os") != "linux" or value.get("runner") not in (None, "", "1", "2")):
            return "error", None
        return "found", value
    except (ValueError, TypeError, RecursionError):
        return "error", None


def capability(refresh=False):
    engine = docker_engine(refresh)
    image = _image()
    common = {**engine, "available": False, "image": image or "", "image_present": None,
              "runner_version": None, "build_image": localsettings.DEFAULT_IMAGE,
              "build_command": "docker build -t securecodeai-sandbox:2-js sandbox"}
    if not image:
        return {**common, "state": "invalid_config", "message":
                "The configured test image name is invalid. Select Set up runtime checks to use this release's test image."}
    if not engine["available"]:
        return common
    executable = docker_executable()
    if not executable:
        return {**common, "state": "diagnostic_error", "message": "The Docker command became unavailable. Restart this app."}
    key = (_key(executable), image)
    cached = _cached(_CACHE, key, refresh)
    if cached is not None:
        return cached
    if not _IMAGE_PROBE_LOCK.acquire(blocking=False):
        return {**common, "state": "checking", "message": "Checking the Docker test image. Refresh in a moment."}
    try:
        found, detail = _image_details(executable, image)
        if found == "missing":
            legacy = False
            if image == localsettings.DEFAULT_IMAGE:
                old, _ = _image_details(executable, "securecodeai-sandbox:1")
                legacy = old == "found"
            value = {**common, "state": "stale_image" if legacy else "image_missing", "image_present": False,
                     "message": "Docker is running. An older test image is installed. Select Set up runtime checks to prepare version 2."
                     if legacy else "Docker is running. The SecureCodeAI test image has not been prepared. Select Set up runtime checks once."}
        elif found == "error":
            value = {**common, "state": "diagnostic_error", "message":
                     "Docker is running, but the test image could not be inspected. Check Docker Desktop and refresh."}
        elif detail["runner"] == "1" or image in {"securecodeai-sandbox:1", "securecodeai-sandbox:2"}:
            value = {**common, "state": "stale_image", "image_present": True, "runner_version": 1,
                     "message": "The selected test image predates JavaScript support. Select Set up runtime checks to prepare the updated image."}
        else:
            value = {**common, "state": "ready", "available": True, "image_present": True,
                     "runner_version": 2 if detail["runner"] == "2" else None,
                     "message": "Docker and the SecureCodeAI test image are ready. Runtime checks will run when you review a fix."}
        return _remember(_CACHE, key, value)
    except (OSError, ValueError, TypeError):
        return _remember(_CACHE, key, {**common, "state": "diagnostic_error", "message":
                         "The Docker image check could not finish. Restart Docker Desktop and refresh."})
    finally:
        _IMAGE_PROBE_LOCK.release()


def _archive(files):
    if not isinstance(files, dict) or len(files) > 500:
        raise ValueError("Sandbox supports at most 500 text files.")
    total = 0
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for path, content in files.items():
            if not isinstance(path, str) or not isinstance(content, str) or len(path) > 240:
                raise ValueError("Invalid sandbox file.")
            if "\\" in path or ":" in path or "\x00" in path or PurePosixPath(path).is_absolute() or any(p in ("", ".", "..") for p in path.split("/")):
                raise ValueError("Unsafe sandbox path.")
            if any(p in (".git", ".venv", "node_modules") for p in PurePosixPath(path).parts):
                continue
            data = content.encode("utf-8")
            total += len(data)
            if len(data) > 2_000_000 or total > 8_000_000:
                raise ValueError("Sandbox source limit exceeded (2 MB per file, 8 MB total).")
            info = tarfile.TarInfo(path)
            info.size, info.mode, info.uid, info.gid = len(data), 0o600, 10001, 10001
            archive.addfile(info, io.BytesIO(data))
    return stream.getvalue()


def run_tests(files, timeout_seconds=30):
    cap = capability()
    if not cap["available"]:
        return {"status": "blocked", "message": cap["message"], "output": "", "exit_code": None, "tests_run": 0, "details": {"image": cap.get("image"), "executed": False}}
    if not any(PurePosixPath(p).name.startswith("test_") and p.endswith(".py") or PurePosixPath(p).name.endswith("_test.py") for p in files):
        return {"status": "blocked", "message": "No Python pytest test files found. Generate or add regression tests first.", "output": "", "exit_code": None, "tests_run": 0, "details": {"executed": False}}
    try:
        payload = _archive(files)
        timeout = max(5, min(120, int(timeout_seconds)))
    except (ValueError, TypeError) as exc:
        return {"status": "error", "message": str(exc), "output": "", "exit_code": None, "tests_run": 0, "details": {"executed": False}}
    executable = docker_executable()
    name = "securecodeai-test-" + uuid.uuid4().hex
    command = [executable, "run", "--rm", "--interactive", "--pull=never", "--name", name,
               "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
               "--user=10001:10001", "--pids-limit=64", "--memory=384m", "--memory-swap=384m", "--cpus=1",
               "--tmpfs=/work:rw,nosuid,nodev,noexec,size=64m,uid=10001,gid=10001,mode=700",
               "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777",
               "--env=PYTHONDONTWRITEBYTECODE=1", "--env=PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
               cap["image"], "python", "-I", "/opt/securecodeai/runner.py", str(timeout)]
    started = time.monotonic()
    try:
        result = _run_bounded(command, timeout=timeout + 12, env=_docker_env(), max_output=1_000_000, input_data=payload)
        details = {"executed": True, "image": cap["image"], "duration_ms": round((time.monotonic() - started) * 1000),
                   "network": "none", "host_mounts": False, "non_root": True, "read_only_root": True,
                   "memory_limit_mb": 384, "timeout_seconds": timeout,
                   "scope": "Python pytest and the Node.js lab bridge, finite tests do not establish security or complete functional equivalence."}
        if result["timed_out"] or result["truncated"]:
            return {"status": "failed", "message": "Sandbox exceeded its time or output limit; the container was stopped.",
                    "output": result["stdout"][-16000:], "exit_code": result["returncode"], "tests_run": 0, "details": details}
        lines = result["stdout"].splitlines()
        markers = [line[len(PREFIX):] for line in lines if line.startswith(PREFIX)]
        summary = None
        if markers:
            try:
                summary = json.loads(base64.b64decode(markers[-1], validate=True))
            except (ValueError, TypeError):
                pass
        output = "\n".join(line for line in lines if not line.startswith(PREFIX))[-32000:]
        if not isinstance(summary, dict):
            return {"status": "error", "message": "The sandbox did not produce a valid test report. The run is not verified.", "output": output,
                    "exit_code": result["returncode"], "tests_run": 0, "details": details}
        tests = summary.get("tests", 0)
        failures = summary.get("failures", 0)
        errors = summary.get("errors", 0)
        skipped = summary.get("skipped", 0)
        if not all(type(n) is int and n >= 0 for n in (tests, failures, errors, skipped)):
            return {"status": "error", "message": "Sandbox test counters were invalid.", "output": output, "exit_code": result["returncode"], "tests_run": 0, "details": details}
        identities, cases = summary.get("test_ids", []), summary.get("test_cases", [])
        if (not isinstance(identities, list) or not isinstance(cases, list)
                or len(identities) > 10_000 or len(cases) > 10_000
                or any(not isinstance(name, str) for name in identities)
                or any(not isinstance(case, dict) or not isinstance(case.get("id"), str)
                       or not isinstance(case.get("file", ""), (str, type(None))) for case in cases)):
            return {"status": "error", "message": "The sandbox returned invalid test identities.",
                    "output": output, "exit_code": result["returncode"], "tests_run": 0, "details": details}
        executed = max(0, tests - skipped)
        passed = result["returncode"] == 0 and summary.get("returncode") == 0 and tests > 0 and executed > 0 and failures == 0 and errors == 0 and summary.get("valid_report") is True
        details.update({"collected": tests, "skipped": skipped, "failures": failures, "errors": errors,
                        "runner_version": summary.get("runner_version", 1), "pytest_exit": summary.get("returncode"),
                        "report_valid": summary.get("valid_report", False), "test_ids": identities, "test_cases": cases, "integrity_limit": "Submitted Python can manipulate its own tests/report; this local Docker harness is not a tamper-proof research oracle or a hostile multi-tenant boundary."})
        return {"status": "passed" if passed else "failed",
                "message": f"{executed} tests executed; {failures} failed, {errors} errors, {skipped} skipped." if tests else "No tests completed; this run cannot validate the patch.",
                "output": output, "exit_code": result["returncode"], "tests_run": executed, "details": details}
    except OSError:
        return {"status": "error", "message": "Docker test process could not start.", "output": "", "exit_code": None, "tests_run": 0, "details": {"executed": False}}
    finally:
        # docker CLI timeout does not itself guarantee container termination.
        try:
            _run_bounded([executable, "rm", "--force", name], timeout=5, env=_docker_env(), max_output=16000)
        except OSError:
            pass
