"""Bounded text archives. Uploaded files are never extracted or executed."""
from __future__ import annotations

import hashlib
import io
import json
import re
import stat
import unicodedata
import zipfile
from pathlib import PurePosixPath

from app.config import MAX_FILES, MAX_FILE_BYTES, MAX_PROJECT_BYTES, MAX_UPLOAD_BYTES

IGNORED_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", "dist", "build", "coverage"}
BINARY_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".exe", ".dll", ".so", ".db", ".sqlite", ".pyc", ".zip", ".mp4"}


def safe_path(path: str) -> str:
    if not isinstance(path, str) or not path or len(path) > 240:
        raise ValueError("Each file needs a relative path of 1–240 characters.")
    if "\\" in path or any(ord(c) < 32 for c in path) or ":" in path:
        raise ValueError(f"Unsafe file path: {path!r}")
    parts = path.split("/")
    if path.startswith("/") or any(p in {"", ".", ".."} for p in parts):
        raise ValueError(f"Unsafe file path: {path!r}")
    if any(len(p) > 120 for p in parts):
        raise ValueError("A filename component is too long.")
    reserved = {"CON", "PRN", "AUX", "NUL"} | {f"{prefix}{i}" for prefix in ("COM", "LPT") for i in range(1, 10)}
    for part in parts:
        if part.endswith((" ", ".")) or any(c in part for c in '<>"|?*') or part.split(".")[0].upper() in reserved:
            raise ValueError(f"Filename is not portable across supported operating systems: {path!r}")
    return str(PurePosixPath(path))


def normalize_files(files: dict[str, str]) -> dict[str, str]:
    if not isinstance(files, dict) or not files:
        raise ValueError("Add at least one source file.")
    if len(files) > MAX_FILES:
        raise ValueError(f"Projects are limited to {MAX_FILES} text files.")
    output, total, portable = {}, 0, set()
    for name, content in files.items():
        path = safe_path(name)
        key = unicodedata.normalize("NFC", path).casefold()
        if key in portable:
            raise ValueError(f"Filename collides on a case-insensitive filesystem: {path}")
        portable.add(key)
        if not isinstance(content, str) or "\x00" in content:
            raise ValueError(f"{path}: only UTF-8 text files are supported.")
        size = len(content.encode("utf-8"))
        if size > MAX_FILE_BYTES:
            raise ValueError(f"{path} exceeds the 1 MB file limit.")
        total += size
        if total > MAX_PROJECT_BYTES:
            raise ValueError("Project source exceeds the 8 MB limit.")
        output[path] = content
    for key in portable:
        pieces = key.split("/")
        if any("/".join(pieces[:i]) in portable for i in range(1, len(pieces))):
            raise ValueError("A project path cannot be both a file and a directory.")
    return output


def files_hash(files: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(files, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def read_zip(data: bytes) -> tuple[dict[str, str], list[str]]:
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("ZIP exceeds the 12 MB compressed limit.")
    files, skipped, total = {}, [], 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > 3000:
                raise ValueError("Archive has too many entries; exclude dependencies and build output.")
            for info in entries:
                if info.is_dir():
                    continue
                path = safe_path(info.filename)
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ValueError(f"Symbolic links are not accepted: {path}")
                if info.flag_bits & 1:
                    raise ValueError("Encrypted ZIP entries are not supported.")
                # Never include local configuration and private keys in project scans or provider inputs.
                filename = PurePosixPath(path).name.lower()
                if (filename == ".env" or filename.startswith(".env.") or
                    filename.endswith((".pem", ".p12", ".pfx", ".key")) or
                    filename in {"id_rsa", "id_ed25519", ".npmrc", ".pypirc"}):
                    skipped.append(path)
                    continue
                if any(p in IGNORED_DIRS for p in path.split("/")) or PurePosixPath(path).suffix.lower() in BINARY_EXTS:
                    skipped.append(path)
                    continue
                if info.file_size > MAX_FILE_BYTES:
                    raise ValueError(f"{path} exceeds the 1 MB file limit.")
                total += info.file_size
                if total > MAX_PROJECT_BYTES or len(files) >= MAX_FILES:
                    raise ValueError("Archive exceeds the 300 file or 8 MB source limit.")
                if path in files:
                    raise ValueError(f"Duplicate archive path: {path}")
                content = archive.read(info)
                try:
                    files[path] = content.decode("utf-8-sig")
                except UnicodeDecodeError:
                    skipped.append(path)
    except zipfile.BadZipFile as exc:
        raise ValueError("The uploaded file is not a readable ZIP archive.") from exc
    # GitHub and folder ZIPs commonly wrap the repository in one top-level folder.
    roots = {p.split("/")[0] for p in files}
    if len(roots) == 1 and files and all("/" in p for p in files) and not roots.intersection({"src", "app", "lib", "backend", "frontend", "tests", "test", "include", "public"}):
        files = {p.split("/", 1)[1]: text for p, text in files.items()}
    return normalize_files(files), skipped


def zip_bytes(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in sorted(normalize_files(files).items()):
            archive.writestr(path, content)
    return buffer.getvalue()


def is_test_file(path: str) -> bool:
    p = PurePosixPath(path)
    return (p.name.startswith("test_") or p.name.endswith("_test.py")
            or p.name in {"conftest.py", "pytest.ini"}
            or any(x in {"test", "tests", "__tests__"} for x in p.parts)
            or bool(re.search(r"\.(test|spec)\.[cm]?[jt]sx?$", p.name)))
