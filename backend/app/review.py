"""Tie a manual test review to immutable source and test contents."""
from __future__ import annotations

import ast
import re

from app.engines.static import validate_syntax
from app.files import files_hash, normalize_files
from app.storage import ConflictError, now


def reviewed_test_files(project, files):
    tests = normalize_files(files)
    if len(tests) > 20:
        raise ValueError("Choose up to 20 test modules.")
    for path, source in tests.items():
        if not re.fullmatch(r"tests/test_[a-zA-Z0-9_]+\.py", path) or path.startswith("tests/test_securecodeai_"):
            raise ValueError("Use your own tests/test_name.py modules. The test_securecodeai_ prefix is reserved.")
        if path in project["files"]:
            raise ValueError("These tests must be new files. Existing project tests stay unchanged.")
        if not all(r["status"] == "passed" for r in validate_syntax({path: source})):
            raise ValueError(f"{path} has invalid Python syntax.")
        tree = ast.parse(source)
        if not any(isinstance(n, ast.FunctionDef) and n.name.startswith("test_") and
                   any(isinstance(item, ast.Assert) for item in ast.walk(n)) for n in tree.body):
            raise ValueError(f"{path} needs a top-level test_ function with an assertion.")
    normalize_files({**project["files"], **tests})
    return tests


def accept_review(store, project_id, revision, *, bundle_id=None, files=None):
    project = store.project(project_id)
    if project["revision"] != revision:
        raise ConflictError("The project has changed. Review the tests for the new version.")
    base = files_hash(project["files"])
    if (bundle_id is None) == (files is None):
        raise ValueError("Select a generated bundle or import new Python tests.")
    if bundle_id is not None:
        bundle = store.artifact(bundle_id, "test_bundle")
        if bundle["project_id"] != project_id or bundle["base_hash"] != base:
            raise ConflictError("The selected tests are for different source code.")
        if bundle["kind"] != "llm":
            raise ValueError("Only AI-generated tests need this review step.")
        normalize_files({**project["files"], **bundle["files"]})
    else:
        tests = reviewed_test_files(project, files)
        bundle = {"kind": "reviewed_python", "behavioral": True, "provider": "user",
                  "files": tests, "base_hash": base, "project_id": project_id,
                  "explanation": "You supplied these extra checks. They run on both versions in Docker."}
    bundle.update(reviewed=True, reviewed_at=now(), reviewed_hash=files_hash(bundle["files"]),
                  run_result={"status": "pending", "tests_run": 0,
                              "message": "Ready for your next fix. Nothing has run yet."})
    return store.save_artifact("test_bundle", bundle, project_id)
