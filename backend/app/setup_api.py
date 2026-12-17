"""Local service discovery and explicit preparation of the shipped test image."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app import config, localsettings
from app.engines import providers, sandbox

router = APIRouter(prefix="/api/setup", tags=["Setup"])
_BUILD_LOCK = threading.Lock()


class OllamaSelection(BaseModel):
    model: str = Field(min_length=1, max_length=200)


def _snapshot(refresh=False):
    with ThreadPoolExecutor(max_workers=2) as pool:
        ollama = pool.submit(providers.ollama_status, refresh)
        docker = pool.submit(sandbox.capability, refresh)
        return {"ollama": ollama.result(), "docker": docker.result(), "building": _BUILD_LOCK.locked()}


@router.get("")
def setup(request: Request, refresh: bool = False):
    if refresh:
        request.app.state.health_cache = None
    return _snapshot(refresh)


@router.post("/ollama")
def choose_ollama(request: Request, body: OllamaSelection):
    selection = providers.select_ollama_model(body.model)
    request.app.state.health_cache = None
    return {"ollama": selection, "docker": sandbox.capability(), "building": _BUILD_LOCK.locked()}


def _build_failure(result):
    if result.get("timed_out"):
        return "The test image build reached its 10-minute limit. Check Docker Desktop and your connection, then select Set up runtime checks again."
    if result.get("truncated"):
        return "The test image build exceeded its output limit. Run setup_checks_windows.bat or setup_checks.sh to see the build output."
    # Preserve actionable categories without returning network credentials,
    # registry URLs, home paths, environment variables or raw build output.
    output = (result.get("stdout", "") + result.get("stderr", "")).casefold()
    if any(text in output for text in ("no space left", "not enough space", "disk quota")):
        return "Docker ran out of disk space while preparing the test image. Free space in Docker Desktop, then try again."
    if any(text in output for text in ("cannot connect", "daemon is not running", "docker daemon", "pipe/docker")):
        return "Docker's engine disconnected during setup. Open Docker Desktop, wait until its engine is running, then try again."
    if any(text in output for text in ("tls handshake", "certificate", "x509")):
        return "Docker could not validate a download's TLS certificate. Check Docker Desktop's proxy or certificate settings."
    if any(text in output for text in ("rate limit", "too many requests", "toomanyrequests")):
        return "The image registry limited the download. Wait for the limit to reset or sign in to Docker Desktop, then try again."
    if any(text in output for text in ("no matching distribution", "could not find a version")):
        return "A required test dependency was unavailable from the package index. Run the setup script to inspect the dependency error."
    if any(text in output for text in ("permission denied", "access is denied")):
        return "Docker denied access while building the test image. Check Docker Desktop permissions, then restart this app."
    if any(text in output for text in ("no such host", "network", "connection", "resolve", "timeout", "timed out")):
        return "Docker could not download the required image or Python packages. Check internet access and Docker Desktop's proxy settings, then try again."
    if any(text in output for text in ("out of memory", "killed", "exit code: 137")):
        return "Docker ran out of memory during setup. Increase its memory allocation or close other applications, then try again."
    return "The test image build did not finish. Run setup_checks_windows.bat or setup_checks.sh to view Docker's error and retry."


def _prepare_image(update):
    engine = sandbox.docker_engine(refresh=True)
    if not engine["available"]:
        raise ValueError(engine["message"])
    executable = sandbox.docker_executable()
    if not executable:
        raise ValueError("The Docker command is unavailable. Restart SecureCodeAI after installing Docker Desktop.")
    context = Path(config.PROJECT_ROOT) / "sandbox"
    for name in ("Dockerfile", "runner.py", "pytest.ini"):
        if not (context / name).is_file() or (context / name).is_symlink():
            raise ValueError("The shipped sandbox files are missing. Extract the complete SecureCodeAI ZIP and start it again.")
    command = [executable, "build", "--label", "org.securecodeai.runner=2", "--tag", localsettings.DEFAULT_IMAGE,
               "--file", str(context / "Dockerfile"), str(context)]
    update(12, "Preparing the test image. Docker may download Python and the test dependencies.")
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(sandbox._run_bounded, command, cwd=str(config.PROJECT_ROOT),
                              timeout=600, env=sandbox._docker_env(), max_output=2_000_000)
        started = time.monotonic()
        while not pending.done():
            # A heartbeat keeps setup visible while Docker downloads dependencies.
            try:
                result = pending.result(timeout=5)
            except TimeoutError:
                elapsed = int(time.monotonic() - started)
                update(min(80, 12 + elapsed // 8), f"Preparing the Docker test image. {elapsed} seconds elapsed.")
            else:
                break
        result = pending.result()
    if result["returncode"] != 0 or result["timed_out"] or result["truncated"]:
        raise ValueError(_build_failure(result))
    update(90, "Checking the prepared image and saving the local selection.")
    found, details = sandbox._image_details(executable, localsettings.DEFAULT_IMAGE)
    if found != "found" or details["runner"] != "2":
        raise ValueError("Docker finished, but its version 2 test image could not be confirmed. Refresh setup and check Docker Desktop.")
    localsettings.use_current_sandbox()
    sandbox.clear_capability_cache()
    ready = sandbox.capability(refresh=True)
    if not ready["available"]:
        raise ValueError(ready["message"])
    return {"docker": ready, "message": "Runtime checks are ready. Return to Review fix and select Check again."}


@router.post("/docker", status_code=202)
def prepare_docker(request: Request):
    # No request body is used. The image, build context and Dockerfile are fixed
    # by this release. This action is invoked only by the user's setup button.
    if not _BUILD_LOCK.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="Runtime checks are already being prepared. Wait for the current setup job.")
    state = request.app.state

    def task(update):
        try:
            return _prepare_image(update)
        except OSError as exc:
            raise ValueError("Docker could not start the build. Open Docker Desktop and restart this app, then try again.") from exc
        finally:
            state.health_cache = None
            sandbox.clear_capability_cache()
            _BUILD_LOCK.release()

    try:
        return state.queue.submit(task, "Preparing runtime checks.")
    except Exception:
        _BUILD_LOCK.release()
        raise
