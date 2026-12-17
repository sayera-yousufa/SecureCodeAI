"""Reproducible sample-level detection evaluation; no invented research scores."""
from __future__ import annotations

import time
from collections import Counter

from app.engines import static, providers, sandbox
from app.examples import DEMO_SQL, REGRESSION_TEST, SECURITY_TEST
from app.files import normalize_files, files_hash, is_test_file
from app.shared import make_finding, stage
from app.storage import new_id, now


def demo_cases():
    pairs = [
        ("sql", DEMO_SQL, DEMO_SQL.replace('f"SELECT id, name FROM users WHERE name = \'{name}\'"', '"SELECT id, name FROM users WHERE name = ?", (name,)'), "CWE-89"),
        ("yaml", "import yaml\ndef load(text):\n    return yaml.load(text, Loader=yaml.Loader)\n", "import yaml\ndef load(text):\n    return yaml.safe_load(text)\n", "CWE-502"),
        ("eval", "def parse(text):\n    return eval(text)\n", "import ast\ndef parse(text):\n    return ast.literal_eval(text)\n", "CWE-95"),
        ("shell", "import subprocess\ndef search(term):\n    return subprocess.run('echo ' + term, shell=True)\n", "import subprocess\ndef search(term):\n    return subprocess.run(['echo', term], check=True)\n", "CWE-78"),
        ("tls", "import requests\ndef fetch(url):\n    return requests.get(url, verify=False, timeout=5)\n", "import requests\ndef fetch(url):\n    return requests.get(url, timeout=5)\n", "CWE-295"),
        ("debug", "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n", "from flask import Flask\napp = Flask(__name__)\nif __name__ == '__main__':\n    app.run(debug=False)\n", "CWE-489"),
    ]
    cases = []
    for topic, bad, good, cwe in pairs:
        for vulnerable, text in [(True, bad), (False, good)]:
            filename = "accounts.py" if topic == "sql" else "sample.py"
            case = {"id": f"demo-{topic}-{'unsafe' if vulnerable else 'control'}", "files": {filename: text},
                    "vulnerable": vulnerable, "expected_cwes": [cwe] if vulnerable else [],
                    "generator": "hand-authored-synthetic", "complexity": "function"}
            if topic == "sql":
                case["files"]["tests/test_accounts.py"] = REGRESSION_TEST
                case["security_tests"] = {"tests/test_security_inputs.py": SECURITY_TEST}
                case["complexity"] = "multi-file"
            cases.append(case)
    return cases


def _metrics(rows):
    eligible = [r for r in rows if r["status"] == "completed"]
    tp = sum(r["predicted_vulnerable"] and r["expected_vulnerable"] for r in eligible)
    fp = sum(r["predicted_vulnerable"] and not r["expected_vulnerable"] for r in eligible)
    tn = sum(not r["predicted_vulnerable"] and not r["expected_vulnerable"] for r in eligible)
    fn = sum(not r["predicted_vulnerable"] and r["expected_vulnerable"] for r in eligible)
    ratio = lambda x, y: round(x / y, 4) if y else None
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = ratio(2 * tp, 2 * tp + fp + fn)
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": precision, "recall": recall, "f1": f1,
            "accuracy": ratio(tp + tn, len(eligible)), "coverage": ratio(len(eligible), len(rows)),
            "evaluated": len(eligible), "total": len(rows), "incomplete": len(rows) - len(eligible)}


def run_benchmark(request, update=lambda *_: None):
    mode = request.get("mode", "static")
    cases = request.get("cases") or demo_cases()
    if not 1 <= len(cases) <= 100:
        raise ValueError("Benchmark datasets must contain 1–100 labeled repository cases.")
    ids = [str(c.get("id", "")) for c in cases]
    if any(not i for i in ids) or len(ids) != len(set(ids)):
        raise ValueError("Each benchmark case requires a unique, nonempty id.")
    # Validate the complete corpus before any paid provider request occurs.
    prepared = []
    dataset_bytes = 0
    for case in cases:
        if not isinstance(case.get("id"), str) or len(case["id"]) > 300:
            raise ValueError("Case identifiers must be nonempty strings of at most 300 characters.")
        if type(case.get("vulnerable")) is not bool:
            raise ValueError("Each case requires a boolean vulnerable ground-truth label; unreviewed null labels cannot be scored.")
        if any(not isinstance(case.get(k, "unspecified"), str) for k in ("generator", "complexity")):
            raise ValueError("Generator and complexity metadata must be strings.")
        source = normalize_files(case.get("files", {}))
        dataset_bytes += sum(len(t.encode()) for t in source.values())
        if dataset_bytes > 16_000_000:
            raise ValueError("Benchmark source exceeds 16 MB across all cases.")
        if case.get("security_tests"):
            security = normalize_files(case["security_tests"])
            if any(not is_test_file(p) or not p.endswith(".py") or p in source for p in security):
                raise ValueError("Security tests need new Python test paths and cannot replace repository files.")
        prepared.append({**case, "files": source})
    cases = prepared
    provider = request.get("provider", "gemini")
    model = request.get("model")
    rows = []
    total_bytes = 0
    for i, case in enumerate(cases):
        update(5 + round(i / len(cases) * 88), f"Evaluating case {i + 1}/{len(cases)}: {case['id']}")
        if not isinstance(case.get("vulnerable"), bool):
            raise ValueError("Each case requires a boolean vulnerable ground-truth label.")
        files = normalize_files(case.get("files", {}))
        total_bytes += sum(len(t.encode()) for t in files.values())
        if total_bytes > 16_000_000:
            raise ValueError("Benchmark source exceeds 16 MB across all cases.")
        started = time.monotonic()
        findings, reasons, engines = [], [], []
        # Ground truth and generator metadata are intentionally not passed to detectors.
        sources = {p: text for p, text in files.items() if not is_test_file(p)} or files
        if mode in {"static", "hybrid", "hybrid_tests"}:
            raw = static.scan(sources)
            findings.extend(raw["findings"])
            engines.append({"name": "builtin", "status": "completed", "coverage": raw.get("coverage", {})})
            if any(s["status"] == "failed" for s in raw.get("syntax", [])):
                reasons.append("Source syntax is invalid; case excluded from detector metrics.")
        if mode in {"llm", "hybrid", "hybrid_tests"}:
            try:
                semantic = providers.analyze(sources, provider, model)
            except providers.ProviderError as exc:
                semantic = stage("llm", "error", str(exc))
            engines.append({"name": "llm", "status": semantic["status"], "details": semantic.get("details", {})})
            if semantic["status"] != "completed":
                reasons.append(semantic["message"])
            findings.extend(semantic.get("findings", []))
        tests = None
        if mode == "hybrid_tests":
            security_tests = case.get("security_tests", {})
            if not security_tests:
                reasons.append("No independent security tests were supplied for this case.")
            else:
                security_tests = normalize_files(security_tests)
                if any(not is_test_file(p) or p in files for p in security_tests):
                    raise ValueError("Security tests need new test paths; they must not replace repository files.")
                tests = sandbox.run_tests({**sources, **security_tests})
                if tests["status"] == "failed":
                    details = tests.get("details", {})
                    # Import errors, timeouts and collection failures are not vulnerability evidence.
                    failures = details.get("failures", 0)
                    errors = details.get("errors", 0)
                    if failures and not errors:
                        findings.append(make_finding("SECURITY-TEST", "Security property test failed", "A supplied security expectation failed in isolated execution. Review the assertion evidence.",
                                                     cwe="CWE-unknown", severity="high", confidence=.8, file=next(iter(security_tests)), source="security_tests"))
                    else:
                        reasons.append("Test execution did not isolate a security assertion failure.")
                elif tests["status"] != "passed":
                    reasons.append(tests["message"])
        actionable = [f for f in findings if f["severity"] in {"critical", "high", "medium"} and f["confidence"] >= .65]
        rows.append({"id": case["id"], "generator": case.get("generator", "unspecified"),
                     "complexity": case.get("complexity", "unspecified"), "files_hash": files_hash(files),
                     "expected_vulnerable": case["vulnerable"], "expected_cwes": case.get("expected_cwes", []),
                     "predicted_vulnerable": bool(actionable), "status": "incomplete" if reasons else "completed",
                     "reasons": reasons, "finding_count": len(actionable), "findings": actionable, "engines": engines,
                     "tests": tests, "duration_ms": round((time.monotonic() - started) * 1000, 2)})
    groups = {}
    for key in sorted({r["generator"] for r in rows}):
        groups[key] = _metrics([r for r in rows if r["generator"] == key])
    complexities = {key: _metrics([r for r in rows if r["complexity"] == key]) for key in sorted({r["complexity"] for r in rows})}
    effective_models = {e.get("details", {}).get("model") for r in rows for e in r["engines"] if e.get("details", {}).get("model")}
    effective_model = next(iter(effective_models)) if len(effective_models) == 1 else model
    return {"id": new_id(), "created_at": now(), "mode": mode, "provider": provider if mode != "static" else None,
            "model": effective_model, "dataset": "custom" if request.get("cases") else "synthetic-demo-v1", "metrics": _metrics(rows),
            "by_generator": groups, "by_complexity": complexities, "cases": rows, "threshold": {"minimum_confidence": .65, "minimum_severity": "medium"},
            "methodology": "Binary classification at repository/sample level. Unavailable required engines/tests exclude the case, never count as a negative. Static baseline uses built-in rules. Hybrid uses the union of built-in and LLM findings. No ground-truth labels are sent to detectors.",
            "limitations": "Synthetic demo cases are rule sanity checks, not evidence of generalization or published BigVul, DiverseVul or CVEfixes performance. Use held-out, independently labeled data for research claims."}
