"""Validation-guided, bounded AI repair. Each attempt is an unapplied proposal."""
from __future__ import annotations

import re

from app.engines.providers import ProviderError
from app.files import files_hash
from app.storage import ConflictError

MAX_ATTEMPTS = 3


def _summary(patch):
    """Use fixed validation labels, never console output, source or prompt text."""
    v = patch["validation"]
    failed = {c["name"] for c in v["checks"] if c["status"] == "failed"}
    tests = v.get("tests", {})
    details = tests.get("details", {})
    if v["status"] == "verified":
        return False, "All required checks passed."
    if any(s["name"] == "llm" and s["status"] == "error" for s in v["after_report"]["stages"]):
        return False, "AI re-scan failed. Check provider settings before trying again."
    if "Source and regression preservation" in failed:
        return True, "Keep the original files, tests and public function signatures unchanged."
    if "Patch integrity" in failed:
        return True, "Keep the original routes and functions. Remove scanner suppression and test shortcuts, and preserve evaluation settings."
    if "Syntax" in failed:
        return True, "Correct the syntax errors in the proposed files."
    if v.get("introduced"):
        return True, "The proposal introduced new findings. Correct them without changing the public interface."
    if "Existing feature regression" in failed or "Before and after behavior" in failed:
        return True, "Keep every original test running and passing. Correct the source without weakening the added checks or removing functionality."
    if tests.get("status") == "failed":
        if (details.get("failures", 0) > 0 and not details.get("errors")
                and details.get("report_valid", False)):
            return True, "One or more assertions failed. Preserve existing behavior and satisfy the security checks."
        return False, "The test run failed without a clear assertion result. Review the test environment."
    if v.get("remaining"):
        return True, "The re-scan still reports findings. Reconsider the proposed changes."
    if not patch.get("diff"):
        return False, "No changes or remaining findings were reported."
    if tests.get("status") in {"blocked", "error"}:
        return False, "Runtime checks are unavailable. Check Docker and validate the same proposal again."
    return False, "Review the incomplete checks. Another code change cannot supply missing evidence."


def _feedback(patch, reason):
    """Minimal summary. No Docker stdout, generated tests, prompts or provider errors."""
    v = patch["validation"]
    def locations(findings):
        # Only original project paths can be cited here. A new file added by
        # the model cannot turn into an untrusted follow-up instruction.
        return [
            {"file": f["file"], "line": f["line"],
             "cwe": f["cwe"] if re.fullmatch(r"CWE-[0-9]{1,8}", f["cwe"]) else "unknown"}
            for f in findings[:20] if f.get("file") in patch["original_files"]
        ]
    return {
        "reason": reason,
        "candidate_changed": bool(patch["diff"]),
        "remaining": locations(v["remaining"]),
        "introduced": locations(v["introduced"]),
        "checks_failed": [c["name"] for c in v["checks"] if c["status"] == "failed"],
        "resolved_count": len(v["resolved"]),
    }


def _rank(patch):
    validation = patch["validation"]
    # Never prefer a failed patch to one that can be reviewed and applied.
    # Missing scanners yield no resolved findings. Avoid ranking by an
    # apparent drop in reported issues when an engine disappeared.
    return (
        {"failed": 0, "partial": 1, "verified": 2}[validation["status"]],
        bool(patch["diff"]), len(validation["resolved"]),
        validation.get("evidence", {}).get("status") == "confirmed",
        -len(validation["introduced"]),
        -sum(c["status"] == "failed" for c in validation["checks"]),
        -len(patch["diff"]),
    )


def _ensure_snapshot(pipeline, project):
    current = pipeline.store.project(project["id"])
    if (current["revision"] != project["revision"]
            or files_hash(current["files"]) != files_hash(project["files"])):
        raise ConflictError("The project changed during repair. Scan the current version before continuing.")


def run(pipeline, project, request, update=lambda *_: None):
    limit = request.get("attempts", 1)
    if type(limit) is not int or not 1 <= limit <= MAX_ATTEMPTS:
        raise ValueError("Choose one, two or three repair attempts.")
    if request.get("strategy") != "llm":
        return pipeline._propose_once(project, request, update)

    history, candidates, seen = [], [], set()
    feedback, stop = None, ""
    request = {**request}
    request.pop("_retry_bundle", None)
    for number in range(1, limit + 1):
        label = f"Proposal {number} of {limit}"
        def progress(percent, message):
            update(max(3, round(((number - 1) * 100 + percent) / limit)), f"{label} · {message}")

        _ensure_snapshot(pipeline, project)
        try:
            patch = pipeline._propose_once(project, request, progress, feedback=feedback)
        except ConflictError:
            raise
        except (ProviderError, ValueError):
            if not candidates:
                raise
            stop = "The next proposal was unavailable or invalid. The earlier proposal is still available for review."
            history.append({"number": number, "patch_id": None, "status": "error", "selected": False,
                            "reason": stop, "resolved": 0, "remaining": None, "introduced": None})
            break
        v = patch["validation"]
        retry, reason = _summary(patch)
        history.append({
            "number": number, "patch_id": patch["id"], "status": v["status"],
            "selected": False, "reason": reason,
            **{k: len(v[k]) for k in ("resolved", "remaining", "introduced")},
        })
        candidates.append(patch)
        if not retry:
            stop = reason
            break
        digest = v["candidate_hash"]
        if digest in seen:
            stop = "The AI repeated a previous proposal. Review the existing changes."
            break
        seen.add(digest)
        if number == limit:
            stop = "The selected attempt limit was reached. Review the proposed changes."
            break
        feedback = _feedback(patch, reason)
        request.update(scan_id=patch["scan_id"], _retry_bundle=patch["test_bundle_id"])

    _ensure_snapshot(pipeline, project)
    selected = max(candidates, key=_rank)
    for entry in history:
        entry["selected"] = entry["patch_id"] == selected["id"]
    selected.update(attempts=history, attempt_limit=limit, stop_reason=stop)
    return pipeline.store.save_artifact("patch", selected, project["id"])
