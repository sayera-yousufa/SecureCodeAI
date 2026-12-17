"""Optional SAST and exact-version dependency audit adapters.

Submitted manifests are parsed as data. No install, build, setup.py, npm script,
repository config, or shell command from the submitted project is executed.
"""
from __future__ import annotations

import importlib.util
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from itertools import islice
from pathlib import Path, PurePosixPath

try:
    import tomllib
except ImportError:  # Python 3.11+ is required, keep a readable fallback.
    tomllib = None

from packaging.requirements import InvalidRequirement, Requirement
from app.shared import make_finding, stage
from app.engines.providers import _request_json, ProviderError

MAX_OUTPUT = 4_000_000
MAX_PACKAGES = 1000
RULES = Path(__file__).resolve().parent.parent / "rules" / "securecodeai.yml"
SEMGREP_ADAPTER_VERSION = "2026.12.06.4"
SEMGREP_DOCKER_IMAGE = "semgrep/semgrep:1.187.0-nonroot"
_LOG = logging.getLogger(__name__)
_DEFERRED_SEMGREP_DIRECTORIES = set()
_SEMGREP_CLEANUP_LOCK = threading.Lock()


def _cleanup_semgrep_directory(path):
    """Housekeeping is independent of the scanner's result, including on Windows.

    Retry briefly, then retain an explicit record rather than losing findings or
    replacing a real scanner error with a cleanup exception. Only directories
    created by this adapter are passed here; no temp-directory glob is deleted.
    """
    for delay in (0, 0.05):
        if delay:
            time.sleep(delay)
        try:
            shutil.rmtree(path)
            return {"status": "completed", "errors": []}
        except FileNotFoundError:
            return {"status": "completed", "errors": []}
        except OSError as exc:
            error = {"type": type(exc).__name__, "winerror": getattr(exc, "winerror", None),
                     "errno": exc.errno}
    return {"status": "deferred", "path": str(path), "errors": [error]}


class _SemgrepWorkspace:
    """Explicit cleanup avoids TemporaryDirectory.__exit__ masking scan results."""

    def __init__(self):
        self.path = None
        self.cleanup_status = "pending"
        self.cleanup_errors = []

    def __enter__(self):
        # A later scan retries only workspaces this server created and finished.
        with _SEMGREP_CLEANUP_LOCK:
            for previous in list(islice(_DEFERRED_SEMGREP_DIRECTORIES, 8)):
                if _cleanup_semgrep_directory(previous)["status"] == "completed":
                    _DEFERRED_SEMGREP_DIRECTORIES.discard(previous)
        self.path = Path(tempfile.mkdtemp(prefix="securecodeai-semgrep-"))
        return self

    def __exit__(self, exc_type, exc, traceback):
        result = _cleanup_semgrep_directory(self.path)
        self.cleanup_status = result["status"]
        self.cleanup_errors = result["errors"]
        if self.cleanup_status == "deferred":
            with _SEMGREP_CLEANUP_LOCK:
                _DEFERRED_SEMGREP_DIRECTORIES.add(str(self.path))
            _LOG.warning("Semgrep temporary workspace cleanup deferred; scan result retained: %s", self.path)
        return False


def _semgrep_backend():
    return os.getenv("SECURECODEAI_SEMGREP_BACKEND", "native").strip().lower()


def _command(name, module=None):
    if name == "semgrep":
        if _semgrep_backend() == "docker":
            docker = shutil.which("docker")
            return [docker] if docker else None
        if os.name == "nt":
            installed = Path(sys.executable).parent / "semgrep.exe"
            if installed.is_file():
                return [str(installed)]
            executable = shutil.which("semgrep")
            if executable:
                return [executable]
        # `python -m semgrep` has deliberately exited with code 2 since 1.38.
        # Run the supported Python CLI directly, in the server's interpreter,
        # avoiding the extra Windows semgrep -> osemgrep -> pysemgrep launchers.
        try:
            if importlib.util.find_spec("semgrep.console_scripts.pysemgrep"):
                return [sys.executable, "-m", "semgrep.console_scripts.pysemgrep"]
        except (ImportError, ValueError, AttributeError):
            pass
        for candidate in ("pysemgrep", "semgrep"):
            executable = shutil.which(candidate)
            if executable:
                return [executable]
        return None
    executable = shutil.which(name)
    if executable:
        return [executable]
    if module:
        try:
            if importlib.util.find_spec(module):
                return [sys.executable, "-m", module]
        except (ImportError, ValueError):
            pass
    return None


def capabilities():
    return [{"id": name, "label": label, "available": bool(_command(name, module)),
             "message": message if _command(name, module) else f"Optional tool missing: install {install}."}
            for name, label, module, install, message in [
                ("bandit", "Bandit", "bandit", "bandit", "Python SAST; submitted code is parsed, not executed."),
                ("semgrep", "Semgrep", "semgrep", "semgrep", "Bundled local Python/JavaScript rule pack; no rule downloads."),
                ("pip-audit", "pip-audit", "pip_audit", "pip-audit", "Exact pins only; pip and dependency resolution disabled."),
                ("npm", "npm audit", None, "Node.js/npm", "Lockfile-only audit with lifecycle scripts disabled.")]]


def _clean_env(home):
    env = {k: v for k, v in os.environ.items() if k in (
        "PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT",
        "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR")}
    # Preserve installed scanner packages even when the server used pip --user,
    # while excluding project/cwd entries and clearing the caller's PYTHONPATH.
    trusted_sites = [str(Path(p).resolve()) for p in sys.path if p and Path(p).name in ("site-packages", "dist-packages")]
    if trusted_sites:
        env["PYTHONPATH"] = os.pathsep.join(trusted_sites)
    env.update({"HOME": str(home), "USERPROFILE": str(home), "TMPDIR": str(home),
                "TEMP": str(home), "TMP": str(home), "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1", "SEMGREP_SEND_METRICS": "off",
                "SEMGREP_ENABLE_VERSION_CHECK": "0", "NO_COLOR": "1"})
    return env


def _kill(process):
    try:
        if os.name != "nt":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            # Limit termination to this invocation's process tree. Killing only
            # a Windows launcher can leave its scanner children running.
            system_root = os.environ.get("SystemRoot") or os.environ.get("SYSTEMROOT")
            taskkill = Path(system_root) / "System32" / "taskkill.exe" if system_root else None
            if process.poll() is None and taskkill and taskkill.is_file():
                try:
                    subprocess.run([str(taskkill), "/PID", str(process.pid), "/T", "/F"],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=3, check=False)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            if process.poll() is None:
                process.kill()
    except (ProcessLookupError, OSError):
        pass


def _run_bounded(command, *, cwd=None, timeout=45, env=None, max_output=MAX_OUTPUT, input_data=None, merge_stderr=True):
    """Drain subprocess output without unbounded RAM/disk and kill on limits."""
    kwargs = {"start_new_session": True} if os.name != "nt" else {}
    proc = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
                            close_fds=True, **kwargs)
    if input_data is not None:
        def feed():
            try:
                proc.stdin.write(input_data)
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass
        threading.Thread(target=feed, daemon=True).start()
    chunks, error_chunks, total, truncated = [], [], [0], [False]
    lock = threading.Lock()
    def consume(stream, target):
        try:
            while True:
                data = stream.read(4096)
                if not data:
                    break
                with lock:
                    remaining = max_output - total[0]
                    target.append(data[:max(0, remaining)])
                    total[0] += len(data)
                    exceeded = total[0] > max_output
                    if exceeded:
                        truncated[0] = True
                if exceeded:
                    _kill(proc)
                    break
        except (OSError, ValueError):
            with lock:
                truncated[0] = True
        finally:
            stream.close()
    workers = [threading.Thread(target=consume, args=(proc.stdout, chunks), daemon=True)]
    if not merge_stderr:
        workers.append(threading.Thread(target=consume, args=(proc.stderr, error_chunks), daemon=True))
    for worker in workers:
        worker.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill(proc)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    for worker in workers:
        worker.join(timeout=3)
    output_incomplete = any(worker.is_alive() for worker in workers)
    if output_incomplete:
        _kill(proc)
    with lock:
        return {"returncode": proc.returncode, "stdout": b"".join(chunks).decode("utf-8", "replace"),
                "stderr": b"".join(error_chunks).decode("utf-8", "replace"), "timed_out": timed_out,
                "truncated": truncated[0] or output_incomplete, "output_incomplete": output_incomplete}


def _safe_write(root, files, allowed=None):
    root = Path(root).resolve()
    count = 0
    for path, content in files.items():
        if not isinstance(path, str) or not isinstance(content, str) or "\\" in path or "\x00" in path or ":" in path:
            raise ValueError("Invalid source path or text.")
        p = PurePosixPath(path)
        if p.is_absolute() or any(part in ("", ".", "..") for part in path.split("/")):
            raise ValueError("Unsafe source path.")
        if allowed is not None and p.suffix.lower() not in allowed:
            continue
        target = root.joinpath(*p.parts)
        if not target.resolve().is_relative_to(root):
            raise ValueError("Source path escapes its temporary directory.")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        count += 1
    return count


def _relative(path, root):
    try:
        return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
    except (ValueError, OSError):
        return str(path).removeprefix("./")


def run_bandit(files):
    started = time.monotonic()
    command = _command("bandit", "bandit")
    if not command:
        return stage("bandit", "skipped", "Bandit is not installed. Install optional scanner requirements.")
    if not any(p.endswith(".py") for p in files):
        return stage("bandit", "skipped", "No Python files to analyze.")
    try:
        with tempfile.TemporaryDirectory(prefix="securecodeai-bandit-") as tmp:
            source = Path(tmp) / "source"
            source.mkdir()
            count = _safe_write(source, files, {".py"})
            # -f json with -o separates JSON from diagnostic logging.
            out = Path(tmp) / "bandit.json"
            result = _run_bounded(command + ["-r", str(source), "-f", "json", "-o", str(out), "--quiet", "--ignore-nosec", "--skip", "B101"],
                                  cwd=tmp, timeout=45, env=_clean_env(tmp))
            if result["timed_out"] or result["truncated"]:
                return stage("bandit", "error", "Bandit exceeded its time/output limit.")
            if result["returncode"] not in (0, 1) or not out.exists() or out.stat().st_size > MAX_OUTPUT:
                return stage("bandit", "error", "Bandit could not complete. Check installation; no clean result was inferred.")
            raw = json.loads(out.read_text(encoding="utf-8"))
            findings = []
            for f in raw.get("results", []):
                confidence = {"HIGH": .95, "MEDIUM": .75, "LOW": .5}.get(f.get("issue_confidence"), .7)
                cwe = f.get("issue_cwe") or {}
                evidence = f.get("code", "")
                # Secret literals are not echoed in reports.
                if f.get("test_id") in ("B105", "B106", "B107"):
                    evidence = "[hardcoded credential value redacted]"
                findings.append(make_finding(f.get("test_id", "bandit"), f.get("test_name", "Bandit finding"),
                    description=f.get("issue_text", ""), cwe=f"CWE-{cwe.get('id', 0)}",
                    severity=f.get("issue_severity", "MEDIUM").lower(), confidence=confidence,
                    file=_relative(f.get("filename", ""), source), line=f.get("line_number", 1),
                    column=f.get("col_offset", 0) + 1, evidence=evidence,
                    recommendation="Review the finding and its CWE; validate any remediation with independent tests.", source="bandit"))
            errors = [{"file": _relative(e.get("filename", ""), source), "message": str(e.get("reason", ""))[:500]} for e in raw.get("errors", [])]
            return stage("bandit", "error" if errors else "completed",
                         f"Bandit analyzed {count} Python files." + (" Some files failed parsing." if errors else ""), findings,
                         {"files_scanned": count, "errors": errors, "nosec_ignored": True, "skipped_rules": ["B101 (assertions; normal pytest assertions are not treated as security defects)"]}, (time.monotonic() - started) * 1000)
    except (OSError, ValueError, KeyError) as exc:
        return stage("bandit", "error", f"Bandit adapter failed ({type(exc).__name__}); no clean result was inferred.")


def _run_semgrep_file_backed(command, *, workspace, cwd, env, timeout=180, max_output=MAX_OUTPUT):
    """Regular files avoid waiting for pipe EOF from inherited child handles."""
    output = Path(workspace) / "scan.stdout"
    diagnostics = Path(workspace) / "scan.stderr"
    timed_out = truncated = False
    started = time.monotonic()
    kwargs = {"start_new_session": True} if os.name != "nt" else {}
    with output.open("wb") as stdout, diagnostics.open("wb") as stderr:
        proc = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=stdout, stderr=stderr, close_fds=True, **kwargs)
        try:
            while True:
                if output.stat().st_size + diagnostics.stat().st_size > max_output:
                    truncated = True
                    break
                if proc.poll() is not None:
                    break
                if time.monotonic() - started >= timeout:
                    timed_out = True
                    break
                time.sleep(0.1)
        finally:
            if proc.poll() is None:
                _kill(proc)
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    timed_out = True
    with output.open("rb") as f:
        data = f.read(max_output + 1)
    with diagnostics.open("rb") as f:
        err = f.read(max(0, max_output - len(data)) + 1)
    truncated = truncated or len(data) + len(err) > max_output
    return {"returncode": proc.returncode, "stdout": data[:max_output].decode("utf-8", "replace"),
            "stderr": err[:max(0, max_output-len(data))].decode("utf-8", "replace"),
            "timed_out": timed_out, "truncated": truncated, "output_incomplete": False,
            "transport": "file-backed", "timeout_seconds": timeout}


def _semgrep_docker_scan(command, workspace, flags):
    """Use pinned non-root official image and only mount staged inputs read-only."""
    workspace = Path(workspace).resolve()
    shutil.copyfile(RULES, workspace / "rules.yml")
    name = "securecodeai-sast-" + uuid.uuid4().hex
    env = {k: v for k, v in os.environ.items() if k in (
        "PATH", "HOME", "USERPROFILE", "SystemRoot", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
        "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_CONFIG")}
    args = command + ["run", "--rm", "--pull=never", "--name", name,
        "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=128", "--memory=1536m", "--cpus=2",
        "--tmpfs=/tmp:rw,nosuid,nodev,size=128m,mode=1777",
        "--env=HOME=/tmp", "--env=SEMGREP_LOG_FILE=/dev/null", "--env=SEMGREP_SEND_METRICS=off",
        "--env=SEMGREP_ENABLE_VERSION_CHECK=0", "--env=PYTHONDONTWRITEBYTECODE=1",
        "--volume", str(workspace / "source") + ":/scan/source:ro",
        "--volume", str(workspace / "rules.yml") + ":/scan/rules.yml:ro",
        "--workdir=/scan/source", "--entrypoint=semgrep", SEMGREP_DOCKER_IMAGE,
        "scan", "--config", "/scan/rules.yml", *flags, "--jobs", "1", "/scan/source"]
    try:
        result = _run_semgrep_file_backed(args, workspace=workspace, cwd=str(RULES.parent), env=env)
        result["transport"] = "docker-file-backed"
        return result
    finally:
        try:
            subprocess.run(command + ["rm", "-f", name], cwd=str(RULES.parent), env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired):
            _LOG.warning("Could not confirm removal of scanner container %s", name)


def _scan_semgrep_workspace(files, command, workspace, supported):
    source = Path(workspace) / "source"
    source.mkdir()
    count = _safe_write(source, files, supported)
    # Semgrep's built-in ignore list skips tests. This trusted empty file makes
    # the explicitly staged target set the scan scope, including regression
    # tests; ignore/config files supplied by a project are never copied here.
    (source / ".semgrepignore").write_text("", encoding="utf-8")
    env = _clean_env(workspace)
    # stderr is already captured. The OS null device avoids a second log handle
    # on Windows; no separate logfile directory has to be deleted afterwards.
    env["SEMGREP_LOG_FILE"] = os.devnull
    env["PYTHONIOENCODING"] = "utf-8"
    backend = _semgrep_backend()
    flags = ["--json", "--quiet", "--metrics=off", "--disable-version-check", "--no-git-ignore",
             "--disable-nosem", "--timeout", "5", "--max-target-bytes", "1000000"]
    if backend == "docker":
        result = _semgrep_docker_scan(command, workspace, flags)
    elif os.name == "nt":
        result = _run_semgrep_file_backed(command + ["scan", "--config", str(RULES), *flags,
                    "--jobs", "1", str(source)], workspace=workspace, cwd=str(RULES.parent), env=env)
    else:
        result = _run_bounded(command + ["scan", "--config", str(RULES), *flags, str(source)],
                              cwd=str(RULES.parent), timeout=60, env=env, merge_stderr=False)
    transport = result.get("transport", "pipe")
    execution = {"backend": backend, "transport": transport, "exit_code": result["returncode"],
                 "timed_out": bool(result["timed_out"]), "truncated": bool(result["truncated"]),
                 "output_incomplete": bool(result.get("output_incomplete")),
                 "timeout_seconds": result.get("timeout_seconds", 60)}
    if execution["timed_out"] or execution["truncated"] or execution["output_incomplete"]:
        reason = ("timed out" if execution["timed_out"] else
                  "did not close output streams" if execution["output_incomplete"] else "exceeded the output limit")
        return stage("semgrep", "error", f"Semgrep {reason} ({transport}); no clean result was inferred.", details=execution)
    if result["returncode"] not in (0, 1):
        hint = (f" Start Docker Desktop and pull {SEMGREP_DOCKER_IMAGE}." if backend == "docker" else " Check installation and bundled rules.")
        return stage("semgrep", "error", f"Semgrep exited with code {result['returncode']}." + hint, details=execution)
    raw = json.loads(result["stdout"])
    if (not isinstance(raw, dict) or not isinstance(raw.get("results"), list)
            or not isinstance(raw.get("errors"), list) or not isinstance(raw.get("paths"), dict)
            or not isinstance(raw["paths"].get("scanned"), list)
            or not all(isinstance(x, str) and x for x in raw["paths"]["scanned"])
            or not all(isinstance(x, dict) for x in raw["results"] + raw["errors"])):
        return stage("semgrep", "error", "Semgrep returned an invalid scan report; no clean result was inferred.")

    def relative_target(path):
        if not isinstance(path, str) or not path:
            raise ValueError("Semgrep target path is missing.")
        if backend == "docker":
            target = PurePosixPath(path)
            relative = target.relative_to(PurePosixPath("/scan/source")) if target.is_absolute() else target
            if not relative.parts or ".." in relative.parts:
                raise ValueError("Unexpected Docker scan target.")
            return relative.as_posix()
        target = Path(path)
        if not target.is_absolute():
            target = RULES.parent / target
        return target.resolve().relative_to(source.resolve()).as_posix()

    expected = {p for p in files if PurePosixPath(p).suffix.lower() in supported}
    scanned = {relative_target(p) for p in raw["paths"]["scanned"]}
    findings = []
    for f in raw["results"]:
        extra, start = f.get("extra"), f.get("start")
        if (not isinstance(extra, dict) or not isinstance(extra.get("metadata", {}), dict)
                or not isinstance(start, dict) or type(start.get("line")) is not int
                or type(start.get("col")) is not int or start["line"] < 1 or start["col"] < 1):
            raise ValueError("Semgrep finding has invalid fields.")
        path = relative_target(f.get("path"))
        if path not in expected:
            raise ValueError("Semgrep finding does not refer to a submitted target.")
        metadata = extra.get("metadata", {})
        cwe = metadata.get("cwe", "CWE-0")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else "CWE-0"
        match = re.search(r"CWE-\d+", str(cwe))
        findings.append(make_finding(f.get("check_id", "semgrep"), metadata.get("title", f.get("check_id", "Semgrep finding")),
            description=extra.get("message", ""), cwe=match.group() if match else "CWE-0",
            severity={"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(extra.get("severity"), "medium"),
            confidence=.8, file=path, line=start["line"], column=start["col"],
            evidence=str(extra.get("lines", ""))[:1000],
            recommendation=metadata.get("recommendation", "Validate inputs and use safer APIs; regression-test the change."), source="semgrep"))
    errors = [{"type": e.get("type", "scan_error"), "message": str(e.get("message", ""))[:500]} for e in raw["errors"]]
    missing = sorted(expected - scanned)
    if missing or scanned - expected:
        errors.append({"type": "IncompleteCoverage", "message": "Semgrep did not confirm every submitted supported target was scanned."})
    return stage("semgrep", "error" if errors else "completed",
                 f"Local Semgrep rule pack scanned {len(scanned & expected)} of {count} supported files."
                 + (" Some targets/rules failed." if errors else ""), findings,
                 {"files_scanned": len(scanned & expected), "files_submitted": count,
                  "unscanned_files": missing, "errors": errors,
                  "rule_pack": "bundled securecodeai; intentionally limited", **execution})


def run_semgrep(files):
    started = time.monotonic()
    backend = _semgrep_backend()
    if backend not in ("native", "docker"):
        return stage("semgrep", "error", "SECURECODEAI_SEMGREP_BACKEND must be native or docker.")
    command = _command("semgrep", "semgrep")
    if not command:
        return stage("semgrep", "skipped", "Docker CLI is missing." if backend == "docker" else "Semgrep is not installed. Install optional scanner requirements.")
    if not RULES.exists():
        return stage("semgrep", "error", "Bundled Semgrep rules are missing.")
    supported = {".py", ".js", ".jsx", ".ts", ".tsx"}
    if not any(PurePosixPath(p).suffix.lower() in supported for p in files):
        return stage("semgrep", "skipped", "The bundled Semgrep pack covers Python and JavaScript/TypeScript only.")
    workspace = _SemgrepWorkspace()
    try:
        with workspace:
            report = _scan_semgrep_workspace(files, command, workspace.path, supported)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        _LOG.exception("Semgrep scan failed; traceback follows for local troubleshooting.")
        winerror = getattr(exc, "winerror", None)
        detail = type(exc).__name__ + (f", WinError {winerror}" if winerror is not None else "")
        report = stage("semgrep", "error", f"Semgrep adapter failed ({detail}); see server terminal. No clean result was inferred.")
    cleanup = {"status": workspace.cleanup_status if workspace.path else "not_created",
               "errors": workspace.cleanup_errors}
    deferred = workspace.cleanup_status == "deferred"
    if deferred:
        cleanup["path"] = str(workspace.path)
        report["message"] += " Temporary workspace cleanup is deferred; the scan outcome is unchanged."
    report["details"].update({"adapter_version": SEMGREP_ADAPTER_VERSION,
                              "cleanup": cleanup, "workspace_cleanup_deferred": deferred})
    report["duration_ms"] = round((time.monotonic() - started) * 1000, 2)
    return report


def _exact_python(spec):
    try:
        requirement = Requirement(spec)
    except InvalidRequirement:
        return None, None, "unsupported requirement syntax"
    specs = list(requirement.specifier)
    if requirement.url:
        return requirement.name, None, "direct URL/local dependency not resolved"
    if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
        version = specs[0].version
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,120}", version):
            return requirement.name, version, "exact pin" + ("; environment marker retained conservatively" if requirement.marker else "")
    return requirement.name, None, "unresolved range; supply an exact lockfile"


def dependency_inventory(files):
    inventory, errors, manifests = [], [], []
    seen = set()
    def add(name, version, ecosystem, path, line=1, reason="exact pin", declaration=None):
        key = (name, version, ecosystem, path)
        if key in seen:
            return
        seen.add(key)
        inventory.append({"name": str(name), "version": version, "ecosystem": ecosystem,
                          "file": path, "line": line, "resolved": bool(version), "reason": reason,
                          "declaration": declaration or (str(version) if version else "")})
    for path, text in files.items():
        name = PurePosixPath(path).name
        try:
            if re.fullmatch(r"requirements[^/]*\.(txt|in)", name, re.I):
                manifests.append(path)
                for lineno, raw in enumerate(text.splitlines(), 1):
                    value = raw.strip()
                    if not value or value.startswith("#"):
                        continue
                    value = re.split(r"\s+#", value, maxsplit=1)[0]
                    if value.startswith("-") or value.endswith("\\"):
                        errors.append({"file": path, "line": lineno, "message": "Requirement include/option/continuation not resolved; use a simple exact-pin lockfile."})
                        continue
                    dep, ver, reason = _exact_python(value)
                    if dep:
                        add(dep, ver, "PyPI", path, lineno, reason, value)
                    else:
                        errors.append({"file": path, "line": lineno, "message": reason})
            elif name == "pyproject.toml" and tomllib:
                manifests.append(path)
                parsed = tomllib.loads(text)
                declarations = list(parsed.get("project", {}).get("dependencies", []))
                for optional in parsed.get("project", {}).get("optional-dependencies", {}).values():
                    declarations.extend(optional)
                for value in declarations:
                    dep, ver, reason = _exact_python(value)
                    if dep:
                        add(dep, ver, "PyPI", path, 1, reason, value)
                    else:
                        errors.append({"file": path, "message": reason})
                if parsed.get("tool", {}).get("poetry", {}).get("dependencies"):
                    errors.append({"file": path, "message": "Poetry declarations require poetry.lock for resolved versions."})
            elif name in ("poetry.lock", "uv.lock") and tomllib:
                manifests.append(path)
                for package in tomllib.loads(text).get("package", []):
                    if package.get("name") and package.get("version"):
                        source = package.get("source", {})
                        external = isinstance(source, dict) and any(k in source for k in ("git", "path", "editable", "virtual", "url"))
                        add(package["name"], None if external else str(package["version"]), "PyPI", path,
                            reason="local/direct dependency not resolved" if external else "lockfile exact version")
            elif name == "Pipfile.lock":
                manifests.append(path)
                parsed = json.loads(text)
                for group in ("default", "develop"):
                    for dep, item in parsed.get(group, {}).items():
                        _, ver, reason = _exact_python(dep + str(item.get("version", "")))
                        add(dep, ver, "PyPI", path, reason=reason)
            elif name in ("package-lock.json", "npm-shrinkwrap.json"):
                manifests.append(path)
                parsed = json.loads(text)
                if parsed.get("lockfileVersion") in (2, 3) and isinstance(parsed.get("packages"), dict):
                    for location, item in parsed["packages"].items():
                        if not location or not isinstance(item, dict):
                            continue
                        dep = item.get("name") or location.split("node_modules/")[-1]
                        version = str(item.get("version", ""))
                        exact = bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", version)) and not item.get("link")
                        add(dep, version if exact else None, "npm", path, reason="lockfile exact version" if exact else "link or unresolved lockfile version")
                elif isinstance(parsed.get("dependencies"), dict):
                    def walk(items, depth=0):
                        if depth > 50:
                            raise ValueError("lockfile too deeply nested")
                        for dep, item in items.items():
                            version = str(item.get("version", ""))
                            exact = bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", version))
                            add(dep, version if exact else None, "npm", path, reason="lockfile exact version" if exact else "unresolved lockfile version")
                            if isinstance(item.get("dependencies"), dict):
                                walk(item["dependencies"], depth + 1)
                    walk(parsed["dependencies"])
                else:
                    errors.append({"file": path, "message": "Unsupported npm lockfile schema."})
            elif name == "package.json":
                manifests.append(path)
                # The sibling lockfile takes precedence over unresolved manifest ranges.
                parent = str(PurePosixPath(path).parent)
                prefix = "" if parent == "." else parent + "/"
                if prefix + "package-lock.json" in files or prefix + "npm-shrinkwrap.json" in files:
                    continue
                parsed = json.loads(text)
                for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    for dep, version in parsed.get(group, {}).items():
                        exact = isinstance(version, str) and bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", version))
                        add(dep, version if exact else None, "npm", path, reason="exact manifest pin; transitive dependencies unknown" if exact else "unresolved range; provide package-lock.json", declaration=str(version))
        except (ValueError, TypeError, AttributeError, RecursionError) as exc:
            errors.append({"file": path, "message": f"Manifest could not be parsed ({type(exc).__name__})."})
    if len(inventory) > MAX_PACKAGES:
        errors.append({"message": f"Inventory exceeds {MAX_PACKAGES} packages; only the first {MAX_PACKAGES} are included."})
        inventory = inventory[:MAX_PACKAGES]
    return inventory, errors, manifests


def _advisory(item, advisory_id, source="osv", description="", severity="medium", fix_versions=None, cwe="CWE-1395"):
    return make_finding(f"DEP-{advisory_id}", f"Known vulnerable dependency: {item['name']} {item['version']}",
        description=description or f"{advisory_id} affects the exact version according to {source}. Severity is a default triage estimate unless provided by the advisory.",
        cwe=cwe, severity=severity, confidence=1.0, file=item["file"], line=item.get("line", 1),
        evidence=f"{item['ecosystem']}:{item['name']}@{item['version']} — {advisory_id}",
        recommendation="Review the advisory and upgrade to a compatible patched release; regenerate the lockfile and run regression tests.",
        source=source, advisory_id=advisory_id, package=item["name"], version=item["version"],
        fix_versions=fix_versions or [], severity_basis="advisory when supplied, otherwise unscored default")


def _osv_scan(inventory):
    findings, checked, errors = [], 0, []
    resolved = [i for i in inventory if i["resolved"]]
    for offset in range(0, len(resolved), 100):
        batch = resolved[offset:offset + 100]
        queries = [{"package": {"name": i["name"], "ecosystem": i["ecosystem"]}, "version": i["version"]} for i in batch]
        raw = _request_json("POST", "https://api.osv.dev/v1/querybatch", payload={"queries": queries}, timeout=25)
        results = raw.get("results", [])
        if not isinstance(results, list) or len(results) != len(batch):
            raise ProviderError("OSV returned an incomplete batch response.")
        for item, result in zip(batch, results):
            if not isinstance(result, dict):
                raise ProviderError("OSV returned malformed package results.")
            page_count = 0
            while True:
                vulns = result.get("vulns", [])
                if not isinstance(vulns, list):
                    raise ProviderError("OSV returned malformed advisories.")
                for advisory in vulns:
                    if not isinstance(advisory, dict) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,140}", str(advisory.get("id", ""))):
                        raise ProviderError("OSV returned an invalid advisory identifier.")
                    findings.append(_advisory(item, advisory["id"]))
                token = result.get("next_page_token")
                if not token:
                    checked += 1
                    break
                page_count += 1
                if page_count > 4:
                    errors.append({"file": item["file"], "package": item["name"], "message": "OSV pagination limit reached; coverage is partial."})
                    break
                raw = _request_json("POST", "https://api.osv.dev/v1/querybatch", payload={"queries": [{
                    "package": {"name": item["name"], "ecosystem": item["ecosystem"]}, "version": item["version"], "page_token": token}]}, timeout=25)
                pages = raw.get("results", [])
                if len(pages) != 1 or not isinstance(pages[0], dict):
                    raise ProviderError("OSV returned incomplete pagination.")
                result = pages[0]
    return findings, checked, errors


def _audit_failure(name, result):
    detail = (result.get("stdout", "") + " " + result.get("stderr", "")).lower()
    if any(text in detail for text in ("name resolution", "nameresolutionerror", "enotfound", "eai_again")):
        return f"{name} could not resolve the advisory-service hostname. Check DNS/network access; no vulnerability result is available."
    if any(text in detail for text in ("connectionerror", "econnrefused", "connection refused", "certificate verify", "timed out")):
        return f"{name} could not reach the advisory service. Check network/TLS settings; no vulnerability result is available."
    return f"{name} did not produce a valid JSON report. Check the tool installation and network access; no clean result was inferred."


def _pip_audit(inventory):
    command = _command("pip-audit", "pip_audit")
    items = [i for i in inventory if i["ecosystem"] == "PyPI" and i["resolved"]]
    if not command:
        return stage("pip-audit", "skipped", "pip-audit is not installed.")
    if not items:
        return stage("pip-audit", "skipped", "No exact Python pins to audit.")
    with tempfile.TemporaryDirectory(prefix="securecodeai-pipaudit-") as tmp:
        req = Path(tmp) / "requirements.txt"
        # Only validated package/version tokens reach this fresh manifest.
        pairs = sorted({(i["name"], i["version"]) for i in items})
        if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", n) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,120}", v) for n, v in pairs):
            return stage("pip-audit", "error", "A package identifier is unsuitable for safe pip-audit input.")
        req.write_text("\n".join(f"{n}=={v}" for n, v in pairs), encoding="utf-8")
        result = _run_bounded(command + ["-r", str(req), "--no-deps", "--disable-pip", "--format", "json", "--progress-spinner", "off", "--timeout", "15"],
                              cwd=tmp, timeout=60, env=_clean_env(tmp), merge_stderr=False)
        if result["timed_out"] or result["truncated"] or result["returncode"] not in (0, 1):
            return stage("pip-audit", "error", "pip-audit did not complete within its safe execution limits.")
        # Some versions print a summary before JSON; only a full trailing object is accepted.
        data = result["stdout"]
        first = data.find("{")
        try:
            raw = json.loads(data[first:] if first >= 0 else data)
        except (ValueError, TypeError):
            return stage("pip-audit", "error", _audit_failure("pip-audit", result))
        if not isinstance(raw, dict) or not isinstance(raw.get("dependencies"), list):
            return stage("pip-audit", "error", "pip-audit returned an unexpected report schema.")
        findings = []
        for dep in raw.get("dependencies", []):
            for item in items:
                if re.sub(r"[-_.]+", "-", item["name"].lower()) == re.sub(r"[-_.]+", "-", dep.get("name", "").lower()) and item["version"] == dep.get("version"):
                    for v in dep.get("vulns", []):
                        findings.append(_advisory(item, v.get("id", "unknown"), "pip-audit", v.get("description", ""), fix_versions=v.get("fix_versions", [])))
        skipped = [d for d in raw.get("dependencies", []) if d.get("skip_reason")]
        return stage("pip-audit", "error" if skipped else "completed", "Audited exact Python pins without pip or dependency resolution.", findings,
                     {"packages_checked": len(raw.get("dependencies", [])) - len(skipped), "skipped": skipped})


def _npm_audit(files, inventory):
    command = _command("npm")
    if not command:
        return stage("npm-audit", "skipped", "npm is not installed.")
    locks = [p for p in files if PurePosixPath(p).name in ("package-lock.json", "npm-shrinkwrap.json")]
    if not locks:
        return stage("npm-audit", "skipped", "npm audit requires package-lock.json or npm-shrinkwrap.json.")
    findings, errors = [], []
    for path in locks[:10]:
        parsed = json.loads(files[path])
        if parsed.get("lockfileVersion") not in (2, 3) or not isinstance(parsed.get("packages"), dict):
            errors.append({"file": path, "message": "Use a v2/v3 npm lockfile for this safe audit adapter."})
            continue
        with tempfile.TemporaryDirectory(prefix="securecodeai-npmaudit-") as tmp:
            # Discard submitted npmrc/package scripts and direct URLs. Only the
            # package graph is needed; registry is explicitly pinned below.
            lock = {"name": "securecodeai-audit", "version": "1.0.0", "lockfileVersion": parsed["lockfileVersion"], "requires": True, "packages": {}}
            for location, item in parsed["packages"].items():
                if not isinstance(item, dict):
                    errors.append({"file": path, "message": "Malformed lockfile package skipped."})
                    continue
                if location and not re.fullmatch(r"(?:node_modules/(?:@[A-Za-z0-9_][A-Za-z0-9_.-]*/)?[A-Za-z0-9_][A-Za-z0-9_.-]*/)*node_modules/(?:@[A-Za-z0-9_][A-Za-z0-9_.-]*/)?[A-Za-z0-9_][A-Za-z0-9_.-]*", location):
                    errors.append({"file": path, "message": "Workspace/non-registry lockfile path is outside this adapter's supported scope."})
                    continue
                if location and (item.get("link") or not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", str(item.get("version", "")))):
                    errors.append({"file": path, "message": "Local/link/unresolved lockfile entry was not sent to npm audit."})
                    continue
                safe = {k: v for k, v in item.items() if k in ("name", "version", "dependencies", "optionalDependencies", "peerDependencies", "dev", "optional", "devOptional")}
                for group in ("dependencies", "optionalDependencies", "peerDependencies"):
                    if isinstance(safe.get(group), dict):
                        declarations = safe[group]
                        safe[group] = {n: v for n, v in declarations.items()
                                       if re.fullmatch(r"(?:@[A-Za-z0-9_][A-Za-z0-9_.-]*/)?[A-Za-z0-9_][A-Za-z0-9_.-]*", n)
                                       and isinstance(v, str) and not any(t in v for t in (":", "/", "\\"))}
                        if len(safe[group]) != len(declarations):
                            errors.append({"file": path, "message": "Unsupported direct/local dependency was excluded from the npm advisory request."})
                lock["packages"][location] = safe
            root = lock["packages"].get("", {})
            package = {"name": "securecodeai-audit", "version": "1.0.0", "private": True,
                       "dependencies": root.get("dependencies", {})}
            Path(tmp, "package.json").write_text(json.dumps(package), encoding="utf-8")
            Path(tmp, "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            Path(tmp, "user.npmrc").write_text("", encoding="utf-8")
            Path(tmp, "global.npmrc").write_text("", encoding="utf-8")
            env = _clean_env(tmp)
            env.update({"npm_config_userconfig": str(Path(tmp, "user.npmrc")), "npm_config_globalconfig": str(Path(tmp, "global.npmrc")), "npm_config_cache": str(Path(tmp, "cache")), "npm_config_ignore_scripts": "true"})
            result = _run_bounded(command + ["audit", "--json", "--package-lock-only", "--ignore-scripts", "--registry=https://registry.npmjs.org", "--fetch-retries=0", "--fetch-timeout=15000"], cwd=tmp, timeout=60, env=env, merge_stderr=False)
            if result["timed_out"] or result["truncated"] or result["returncode"] not in (0, 1):
                errors.append({"file": path, "message": "npm audit failed or exceeded execution limits."})
                continue
            try:
                raw = json.loads(result["stdout"])
            except (ValueError, TypeError):
                errors.append({"file": path, "message": _audit_failure("npm audit", result)})
                continue
            if not isinstance(raw, dict):
                errors.append({"file": path, "message": "npm audit returned an unexpected report schema."})
                continue
            if raw.get("error"):
                errors.append({"file": path, "message": _audit_failure("npm audit", result)})
                continue
            for name, v in raw.get("vulnerabilities", {}).items():
                items = [i for i in inventory if i["file"] == path and i["name"] == name and i["resolved"]]
                for item in items:
                    for via in v.get("via", []):
                        if isinstance(via, dict):
                            advisory_id = str(via.get("source", name))
                            cwes = via.get("cwe", [])
                            findings.append(_advisory(item, "NPM-" + advisory_id, "npm-audit", via.get("title", ""),
                                                     via.get("severity", "medium"), cwe=cwes[0] if cwes else "CWE-1395"))
    if len(locks) > 10:
        errors.append({"message": "Only the first 10 npm lockfiles were audited."})
    return stage("npm-audit", "error" if errors else "completed", "npm audit could not complete for every lockfile." if errors else "Audited sanitized lockfiles; no npm installation or lifecycle scripts were run.", findings, {"errors": errors, "lockfiles": min(10, len(locks))})


def scan_dependencies(files, online=False, use_pip_audit=False, use_npm_audit=False):
    started = time.monotonic()
    inventory, errors, manifests = dependency_inventory(files)
    resolved = [i for i in inventory if i["resolved"]]
    findings, audits, checked = [], [], 0
    if online and resolved:
        try:
            found, checked, osv_errors = _osv_scan(inventory)
            findings.extend(found)
            errors.extend(osv_errors)
            audits.append(stage("osv", "error" if osv_errors else "completed", f"OSV queried {checked} exact package versions.", found, {"packages_checked": checked}))
        except (ProviderError, ValueError, KeyError, TypeError) as exc:
            errors.append({"message": "OSV lookup failed; dependency vulnerabilities are not fully checked."})
            audits.append(stage("osv", "error", str(exc) if isinstance(exc, ProviderError) else "OSV response could not be parsed."))
    else:
        audits.append(stage("osv", "skipped", "Online advisory lookup is disabled." if not online else "No exact package versions available."))
    for selected, name, callback in ((use_pip_audit, "pip-audit", lambda: _pip_audit(inventory)),
                                      (use_npm_audit, "npm-audit", lambda: _npm_audit(files, inventory))):
        if selected:
            if not online:
                audits.append(stage(name, "blocked", "Enable online dependency checks to authorize advisory-service requests."))
            else:
                try:
                    audit = callback()
                except (OSError, ValueError, TypeError, KeyError) as exc:
                    audit = stage(name, "error", f"Audit adapter failed ({type(exc).__name__}); no clean result was inferred.")
                audits.append(audit)
                findings.extend(audit.get("findings", []))
    unknown = len(inventory) - len(resolved)
    coverage = {"manifests": len(manifests), "packages_total": len(inventory), "exact_versions": len(resolved),
                "unresolved_versions": unknown, "osv_checked": checked, "online_requested": bool(online),
                "complete": bool(online and checked == len(inventory) and not unknown and not errors and not any(a["status"] in ("error", "blocked") or (a["name"] != "osv" and a["status"] == "skipped") for a in audits)),
                "scope": "Declared/locked packages only. Missing lockfiles leave transitive dependencies unknown; environment markers are not filtered. No package authenticity or provenance guarantee."}
    if not manifests:
        status, message = "skipped", "No supported dependency manifests found; dependency inventory is unknown."
    elif errors or any(a["status"] == "error" for a in audits):
        status, message = "error", "Dependency inventory is available, but advisory coverage is incomplete."
    elif not online or unknown:
        status, message = "completed", f"Inventoried {len(inventory)} dependencies; advisory coverage is incomplete ({unknown} unresolved versions)."
    else:
        status, message = "completed", f"Inventoried {len(inventory)} dependencies and checked {checked} exact versions against OSV."
    return stage("dependencies", status, message, findings, {"inventory": inventory, "coverage": coverage, "errors": errors, "audits": audits, "manifests": manifests, "vulnerability_status": "not_checked" if not online else ("checked" if coverage["complete"] else "partial")}, (time.monotonic() - started) * 1000)
