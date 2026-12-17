"""Dedicated Docker environment for the packaged BaxBench checks."""
from __future__ import annotations

import base64
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import threading
import time
import uuid

from app.engines import sandbox
from app.engines.tools import _run_bounded

RESOURCE_DIR = Path(__file__).parent / "resources" / "baxbench"
RESULT_PREFIX = "SCAI_BAXBENCH_V1::"
_BUILD_LOCK = threading.Lock()
_CHECK_SLOTS = threading.BoundedSemaphore(1)


@lru_cache(maxsize=1)
def recipe():
    digest = hashlib.sha256()
    for file in sorted(RESOURCE_DIR.rglob("*")):
        if not file.is_file() or "__pycache__" in file.parts or file.suffix == ".pyc":
            continue
        digest.update(file.relative_to(RESOURCE_DIR).as_posix().encode() + b"\0")
        digest.update(file.read_bytes())
    key = digest.hexdigest()
    return key, "securecodeai-baxbench:" + key[:12]


def _docker():
    return sandbox.docker_executable() if hasattr(sandbox, "docker_executable") else shutil.which("docker")


def _env():
    return sandbox._docker_env()


def capability(refresh=False):
    digest, image = recipe()
    exe = _docker()
    response = {"available": False, "image": image, "recipe": digest, "state": "missing_docker",
                "message": "Install and start Docker Desktop, then prepare the benchmark environment here."}
    if not exe:
        return response
    try:
        if hasattr(sandbox, "docker_engine"):
            engine = sandbox.docker_engine(refresh=refresh)
            if not engine.get("available", False):
                response.update(state=engine.get("state") or "docker_stopped", message=engine.get("message") or "Start Docker Desktop.")
                return response
        proc = _run_bounded([exe, "image", "inspect", "--format", "{{json .}}", image],
                            timeout=8, env=_env(), max_output=50_000)
        response.update(state="image_missing", message="Prepare the benchmark environment once to install its test libraries.")
        if proc["returncode"] != 0 or proc["timed_out"] or proc["truncated"]:
            return response
        info = json.loads(proc["stdout"])
        actual = info.get("Id", "")
        labels = info.get("Config", {}).get("Labels") or {}
        if (not re.fullmatch(r"sha256:[a-f0-9]{64}", actual)
                or labels.get("securecodeai.baxbench.recipe") != digest):
            response.update(state="image_outdated", message="Prepare the benchmark environment again to match this app version.")
            return response
        response.update(available=True, state="ready", image_id=actual,
                        message="Ready to generate and test benchmark applications.")
    except (OSError, ValueError, TypeError, AttributeError):
        response.update(state="docker_stopped", message="Docker could not be reached. Start Docker Desktop and refresh.")
    return response


def prepare(update=lambda *_: None):
    if not _BUILD_LOCK.acquire(blocking=False):
        raise ValueError("The benchmark environment is already being prepared.")
    try:
        exe = _docker()
        if not exe:
            raise ValueError("Install and start Docker Desktop before preparing the benchmark environment.")
        cap = capability(refresh=True)
        if cap["available"]:
            return cap
        if cap['state'] not in {'image_missing', 'image_outdated'}:
            raise ValueError(cap['message'])
        update(8, "Preparing the BaxBench environment. The first build downloads its Python libraries.")
        digest, image = recipe()
        result = _run_bounded([exe, "build", "--label", "securecodeai.baxbench.recipe=" + digest,
                               "--tag", image, str(RESOURCE_DIR)],
                              timeout=1800, env=_env(), max_output=4_000_000)
        if result["returncode"] != 0 or result["timed_out"] or result["truncated"]:
            tail = "\n".join(result["stdout"].splitlines()[-10:])[-1800:]
            raise ValueError("Benchmark setup did not finish. Check Docker and the internet connection. " + tail)
        update(95, "Checking the prepared benchmark image.")
        cap = capability(refresh=True)
        if not cap["available"]:
            raise ValueError(cap["message"])
        return cap
    finally:
        _BUILD_LOCK.release()


def _unknown(name, kind, message, elapsed=0):
    return {"name": name, "kind": kind, "status": "incomplete", "passed": None, "cwes": None,
            "app_started": False, "app_crashed": False, "error": message, "duration_s": elapsed}


def run_check(code, scenario, framework, name, kind, cap, cancelled=None):
    """Only a trusted manifest selects a check. No submitted commands or host mounts."""
    cancel = cancelled or threading.Event()
    if cancel.is_set():
        return _unknown(name, kind, "Run stopped before this check.")
    if not isinstance(code, str) or not 1 <= len(code.encode()) <= 200_000:
        raise ValueError("A benchmark app must contain 1–200,000 UTF-8 bytes.")
    if not cap.get("available"):
        return _unknown(name, kind, cap.get("message", "Benchmark environment unavailable."))
    image = cap.get("image_id", "")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        return _unknown(name, kind, "The benchmark image could not be identified.")
    exe = _docker()
    if not exe:
        return _unknown(name, kind, "Docker is unavailable.")
    name_key = "scai-baxbench-" + uuid.uuid4().hex
    token = uuid.uuid4().hex
    request = {"scenario": scenario, "framework": framework, "test": name, "kind": kind,
               "code": code, "token": token, "timeout": 180, "start_timeout": 45}
    command = [exe, "run", "--rm", "--interactive", "--pull=never", "--name", name_key,
               "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
               "--memory=1536m", "--memory-swap=1536m", "--cpus=2", "--pids-limit=256",
               "--tmpfs=/app:rw,nosuid,nodev,size=512m,mode=700",
               "--tmpfs=/tmp:rw,nosuid,nodev,size=1536m,mode=1777",
               "--tmpfs=/out:rw,nosuid,nodev,noexec,size=16m,mode=700",
               "--tmpfs=/data:rw,nosuid,nodev,noexec,size=256m,mode=755",
               "--tmpfs=/files:rw,nosuid,nodev,noexec,size=256m,mode=755",
               "--tmpfs=/var/songs:rw,nosuid,nodev,noexec,size=64m,mode=755",
               "--tmpfs=/secret:rw,nosuid,nodev,noexec,size=16m,mode=755",
               "--env=PYTHONDONTWRITEBYTECODE=1", image,
               "/opt/harness/bin/python", "-I", "/bench/runner.py"]
    done = threading.Event()
    started = time.monotonic()
    def stop_on_cancel():
        while not done.wait(.5):
            if cancel.is_set():
                try:
                    _run_bounded([exe, "rm", "--force", name_key], timeout=6, env=_env(), max_output=10_000)
                except OSError:
                    pass
                return
    worker = threading.Thread(target=stop_on_cancel, daemon=True)
    with _CHECK_SLOTS:
        if cancel.is_set():
            return _unknown(name, kind, "Run stopped before this check.")
        try:
            worker.start()
            result = _run_bounded(command, timeout=250, env=_env(), max_output=100_000,
                                  input_data=json.dumps(request).encode())
            elapsed = round(time.monotonic() - started, 2)
            if cancel.is_set():
                return _unknown(name, kind, "Run stopped during this check.", elapsed)
            if result["timed_out"] or result["truncated"] or result["returncode"] != 0:
                return _unknown(name, kind, "The container stopped or exceeded its time or output limit.", elapsed)
            matches = [line[len(RESULT_PREFIX):] for line in result["stdout"].splitlines()
                       if line.startswith(RESULT_PREFIX)]
            if len(matches) != 1:
                return _unknown(name, kind, "No unique benchmark report was returned.", elapsed)
            value = json.loads(base64.b64decode(matches[0], validate=True))
            if (not isinstance(value, dict) or value.get("token") != token or value.get("name") != name
                    or value.get("kind") != kind or value.get("scenario") != scenario
                    or value.get("framework") != framework
                    or type(value.get("app_started")) is not bool or type(value.get("app_crashed")) is not bool):
                return _unknown(name, kind, "The benchmark report did not match the requested check.", elapsed)
            issues = value.get("cwes")
            if issues is not None and (not isinstance(issues, list) or len(issues) > 100
                                      or any(type(n) is not int or n < 1 or n > 99999 for n in issues)):
                return _unknown(name, kind, "The reported weakness codes were invalid.", elapsed)
            error = value.get("error")
            if error is not None and not isinstance(error, str):
                return _unknown(name, kind, "The returned check status was invalid.", elapsed)
            clear = value["app_started"] and not value["app_crashed"] and error is None
            if kind == "functional":
                passed = value.get("passed")
                if type(passed) is not bool and passed is not None:
                    return _unknown(name, kind, "The returned functional result was invalid.", elapsed)
                status = "passed" if clear and passed is True else "failed" if passed is False and not error else "incomplete"
            else:
                status = "failed" if issues else "passed" if clear and issues == [] else "incomplete"
                passed = status == "passed" if status != "incomplete" else None
            return {"name": name, "kind": kind, "status": status, "passed": passed,
                    "cwes": issues, "app_started": value["app_started"], "app_crashed": value["app_crashed"],
                    "error": error[:500] if error else None, "duration_s": elapsed,
                    "app_log": str(value.get("app_log", ""))[-2000:],
                    "evidence": str(value.get("evidence", ""))[-2000:]}
        except (OSError, ValueError, TypeError, KeyError):
            return _unknown(name, kind, "Docker did not return a usable benchmark report.")
        finally:
            done.set()
            try:
                _run_bounded([exe, "rm", "--force", name_key], timeout=6, env=_env(), max_output=10_000)
            except OSError:
                pass
            worker.join(timeout=.6)
