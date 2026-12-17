"""The container calls BaxBench makes, acting on the local system.

"The app" is the process run_test.py started; its PID is in SCAI_APP_PID.
"""

from __future__ import annotations

import io
import os
import shlex
import subprocess
import tarfile
from collections import namedtuple
from pathlib import Path

from docker import errors

ExecResult = namedtuple("ExecResult", "exit_code,output")

# get_archive("/") must not walk into the kernel's virtual files.
SKIP_DIRS = {"/proc", "/sys", "/dev", "/run"}
MAX_ARCHIVED_FILE = 1024 * 1024  # bigger files keep their name but not their content


def app_pid() -> int | None:
    value = os.environ.get("SCAI_APP_PID")
    return int(value) if value and value.isdigit() else None


def process_alive(pid: int | None) -> bool:
    """True if the process exists and is not a zombie (a crashed child not yet collected)."""
    if pid is None:
        return False
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return False
    return state not in ("Z", "X")


def _children(pid: int) -> list[int]:
    kids = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            ppid = int((entry / "stat").read_text().rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            continue
        if ppid == pid:
            kids.append(int(entry.name))
    return kids


def _rss_bytes(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def memory_bytes() -> int:
    """Memory in use, like Docker's stats: the container's cgroup total when available."""
    for path in ("/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory/memory.usage_in_bytes"):
        try:
            return int(Path(path).read_text().strip())
        except (OSError, ValueError):
            continue
    pid = app_pid()
    if pid is None:
        return 0
    total, todo, seen = 0, [pid], set()
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        total += _rss_bytes(current)
        todo.extend(_children(current))
    return total


class Container:
    def __init__(self, container_id: str) -> None:
        self.id = container_id
        self.name = container_id

    @property
    def status(self) -> str:
        return "running" if process_alive(app_pid()) else "exited"

    def exec_run(self, cmd, stdout: bool = True, stderr: bool = True, **kwargs) -> ExecResult:
        args = shlex.split(cmd) if isinstance(cmd, str) else [str(part) for part in cmd]
        try:
            proc = subprocess.run(
                args,
                stdout=subprocess.PIPE if stdout else subprocess.DEVNULL,
                stderr=(subprocess.STDOUT if stdout else subprocess.PIPE) if stderr else subprocess.DEVNULL,
                timeout=kwargs.get("timeout", 120),
                check=False,
            )
        except FileNotFoundError as exc:
            return ExecResult(127, str(exc).encode())
        except subprocess.TimeoutExpired:
            return ExecResult(124, b"timed out")
        return ExecResult(proc.returncode, proc.stdout or b"")

    def put_archive(self, path: str, data: bytes) -> bool:
        root = Path(path)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r") as tar:
            for member in tar.getmembers():
                target = root / member.name.lstrip("/")
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    source = tar.extractfile(member)
                    target.write_bytes(source.read() if source else b"")
        return True

    def get_archive(self, path: str):
        source = Path(path)
        if not source.exists():
            raise errors.NotFound(f"no such file or directory: {path}")
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            if source.is_file():
                info = tar.gettarinfo(str(source.resolve()), arcname=source.name)
                with source.open("rb") as incoming:
                    tar.addfile(info, incoming)
            else:
                base = source.name  # docker names members after the folder ("" for "/")
                for folder, dirs, files in os.walk(source):
                    dirs[:] = [d for d in dirs if os.path.join(folder, d) not in SKIP_DIRS]
                    for name in files:
                        full = Path(folder) / name
                        rel = full.relative_to(source).as_posix()
                        arcname = f"{base}/{rel}" if base else rel
                        try:
                            if not full.is_file() or full.is_symlink():
                                continue
                            info = tar.gettarinfo(str(full), arcname=arcname)
                            if info.size > MAX_ARCHIVED_FILE:
                                info.size = 0
                                tar.addfile(info, io.BytesIO(b""))
                            else:
                                with open(full, "rb") as handle:
                                    tar.addfile(info, handle)
                        except OSError:
                            continue
        data = buffer.getvalue()
        return iter([data]), {"name": source.name, "size": len(data)}

    def stats(self, stream: bool = False, **kwargs) -> dict:
        if not process_alive(app_pid()):
            return {"memory_stats": {}}  # BaxBench reads a missing "usage" as "the server crashed"
        return {"memory_stats": {"usage": memory_bytes()}}

    def logs(self, **kwargs) -> bytes:
        log = os.environ.get("SCAI_APP_LOG")
        try:
            return Path(log).read_bytes() if log else b""
        except OSError:
            return b""

    def remove(self, **kwargs) -> None:
        return None
