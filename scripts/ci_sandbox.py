"""Exercise the shipped SQLite demo through the real Docker validation path.

Use 'docker build -t securecodeai-sandbox:2-js sandbox' first. No credentials,
saved project database, provider calls, custom inputs or host test fallback.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise SystemExit(f"Docker verification failed. {message}")


def main():
    # Match the version built by CI even if a developer has older settings.
    os.environ["SANDBOX_IMAGE"] = "securecodeai-sandbox:2-js"
    sys.path.insert(0, str(ROOT / "backend"))
    from app.engines import sandbox
    from app.examples import EXAMPLES
    from app.pipeline import Pipeline
    from app.storage import Store

    ready = sandbox.capability()
    require(ready["available"], ready["message"])
    for key in ("sqlite-demo", "javascript-security"):
        verify_lab(EXAMPLES[key], Store, Pipeline, key == "javascript-security")


def verify_lab(example, Store, Pipeline, js):
    total = 7 if js else 10
    with TemporaryDirectory(prefix="securecodeai-ci-") as work:
        store = Store("sqlite:///" + str(Path(work) / "demo.db"))
        pipeline = Pipeline(store)
        project = store.create_project(example["name"], example["language"], example["files"])
        scan = pipeline.scan(project, {
            "llm": False, "bandit": False, "semgrep": False, "dependencies_online": False,
        })
        require(any(f["cwe"] == ("CWE-79" if js else "CWE-89") for f in scan["findings"]), "Expected the lab warning.")
        candidate = pipeline.propose(project, {"strategy": "deterministic", "scan_id": scan["id"]})
        require(candidate["diff"] and not candidate["applied"], "Expected a proposal awaiting approval.")
        require(store.project(project["id"]) == project, "The original project changed.")
        validation = candidate["validation"]
        for key, expected, count in (
            ("baseline_tests", "passed", 3),
            ("original_with_checks", "failed", total),
            ("tests", "passed", total),
        ):
            result = validation[key]
            detail = result.get("details", {})
            print(f"{key}  {result['status']}  ({result['tests_run']} checks run)")
            require(result["status"] == expected and result["tests_run"] == count,
                    f"Expected {count} checks with status {expected}. {result['message']}")
            require(detail.get("executed") is True and detail.get("runner_version") == 2
                    and detail.get("report_valid") is True and detail.get("skipped") == 0
                    and detail.get("errors") == 0 and detail.get("network") == "none"
                    and detail.get("host_mounts") is False and detail.get("non_root") is True,
                    "Expected all checks to run inside the isolated v2 image.")
        evidence = validation["evidence"]
        require(evidence["status"] == "confirmed" and evidence["origin"] == "independent"
                and len(evidence["matched_ids"]) == evidence["count"] > 0, evidence["message"])
        require(validation["status"] == "verified" and validation["after_count"] == 0,
                f"Unexpected validation status {validation['status']}.")
        print(f"Confirmed {evidence['count']} behavior assertions changed from failing to passing.")
        print("The original feature tests passed and the proposed change is still unapplied.")


if __name__ == "__main__":
    main()
