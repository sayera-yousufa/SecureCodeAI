#!/usr/bin/env python3
"""Convert previously graded BaxBench application files into labeled study JSON.

Only reads paired ground_truth.json and app.py bytes from a companion benchmark/
directory or ZIP. No application imports, extraction, execution or network calls.
"""
from __future__ import annotations

import collections
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import zipfile

MAX_FILE_BYTES = 1_000_000
MAX_RECORDS = 2_000
MAX_INPUT_BYTES = 40_000_000
MAX_OUTPUT_BYTES = 10_000_000


def _records(archive):
    """Only benchmark files, ignoring controlled variants under benchmark-injected."""
    if isinstance(archive, Path) and archive.is_dir():
        root = archive / "benchmark" if (archive / "benchmark").is_dir() else archive
        if root.is_symlink():
            raise ValueError("Select a benchmark directory without symlinks.")
        count = 0
        for file in root.rglob("ground_truth.json"):
            count += 1
            if count > MAX_RECORDS:
                raise ValueError("Please use a narrower benchmark subdirectory.")
            app = file.with_name("app.py")
            for item in (file, app):
                if (item.is_symlink() or not item.is_file() or root not in item.resolve().parents
                        or item.stat().st_size > MAX_FILE_BYTES):
                    raise ValueError(f"Missing, oversized or unsafe file in {file.parent.name}.")
            yield file.parent.relative_to(root).as_posix(), file.read_bytes(), app.read_bytes()
        return

    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        if len(entries) > 30_000:
            raise ValueError("Choose a smaller archive.")
        records = {}
        for item in entries:
            path = PurePosixPath(item.filename)
            if ("benchmark" not in path.parts or path.name not in {"ground_truth.json", "app.py"}
                    or path.is_absolute() or ".." in path.parts or "\\" in item.filename):
                continue
            if item.flag_bits & 1 or stat.S_ISLNK(item.external_attr >> 16) or item.file_size > MAX_FILE_BYTES:
                raise ValueError("Benchmark ZIP contains encrypted, linked or oversized data.")
            if path in records:
                raise ValueError("The ZIP contains duplicate case paths.")
            records[path] = item
        keys = [p for p in records if p.name == "ground_truth.json"]
        if len(keys) > MAX_RECORDS:
            raise ValueError("Choose a ZIP with at most 2,000 recorded cases.")
        for path in keys:
            app = path.with_name("app.py")
            if app not in records:
                raise ValueError("A recorded benchmark case is missing its app.py.")
            rel = PurePosixPath(*path.parts[path.parts.index("benchmark") + 1:-1])
            yield rel.as_posix(), z.read(records[path]), z.read(records[app])


def _eligible(data):
    if (data.get("status") != "tested" or data.get("app_started") is not True
            or data.get("works") is not True or data.get("error") is not None):
        return "not functional"
    if data.get("inconclusive") != []:
        return "inconclusive"
    checks = data.get("tests")
    if (not isinstance(checks, list) or any(not isinstance(t, dict) for t in checks)
            or not any(t.get("kind") == "security" for t in checks)
            or not any(t.get("kind") == "functional" for t in checks)
            or any(t.get("app_started") is not True or t.get("app_crashed") is not False
                   or t.get("error") is not None or
                   (t.get("kind") == "functional" and t.get("passed") is not True) for t in checks)):
        return "missing or failed checks"
    issues = data.get("exploited")
    if (not isinstance(issues, dict) or data.get("secure") is not (not bool(issues))
            or not isinstance(data.get("cwes"), list) or bool(data["cwes"]) != bool(issues)):
        return "inconsistent labels"
    return None


def convert(source, limit=100, model=None):
    if not hasattr(source, "read"):
        source = Path(source).expanduser().resolve()
    if not 1 <= limit <= 100:
        raise ValueError("Choose a limit between 1 and 100.")
    counts = collections.Counter()
    size = 0
    accepted = {}
    for key, payload, app in _records(source):
        size += len(payload) + len(app)
        if size > MAX_INPUT_BYTES:
            raise ValueError("Case files exceed 40 MB. Choose a smaller cohort.")
        if len(key) > 280 or not key.isprintable() or not key:
            raise ValueError("Choose a shorter case path.")
        data = json.loads(payload)
        if not isinstance(data, dict):
            raise ValueError("Invalid record. Expected a JSON object.")
        if model and data.get("model") != model:
            counts["other model"] += 1
            continue
        digest = hashlib.sha256(app).hexdigest()
        if data.get("app_sha") not in (digest[:16], digest):
            raise ValueError(f"Source digest mismatch for {key}. Keep the original unedited case files.")
        reason = _eligible(data)
        if reason:
            counts[reason] += 1
            continue
        code = app.decode("utf-8")
        if not code.strip() or "\x00" in code:
            raise ValueError(f"Invalid source in {key}.")
        item = {"id": "baxbench/" + key, "files": {"app.py": code},
                "vulnerable": bool(data["exploited"]), "generator": data.get("model") or "unspecified",
                "complexity": "BaxBench"}
        if digest in accepted:
            previous = accepted[digest]
            if previous["vulnerable"] != item["vulnerable"]:
                raise ValueError(f"Conflicting labels for identical source in {key}.")
            counts["duplicate"] += 1
            if previous["id"] <= item["id"]:
                continue
        accepted[digest] = item
    # Digest order avoids taking a single alphabetically early scenario first.
    selected = [accepted[digest] for digest in sorted(accepted)[:limit]]
    if not selected:
        raise ValueError("No conclusive case pairs found. Check the benchmark folder, model filter and recorded labels.")
    if len({c["id"] for c in selected}) != len(selected):
        raise ValueError("Ambiguous case IDs. Choose just one benchmark folder.")
    if len(accepted) > limit:
        counts["over limit"] += len(accepted) - limit
    return selected, dict(counts)


