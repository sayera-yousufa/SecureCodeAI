"""Compare detectors on common cases or inspect previously recorded BaxBench data.

Neither workflow starts applications or runs supplied tests. The benchmark adapter
runs only the existing static / model analysis modes against source text.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import math
from datetime import datetime
from pathlib import PurePosixPath

from app.benchmark import _metrics, demo_cases, run_benchmark
from app.engines import providers
from app.files import is_test_file, normalize_files
from app.reports import _cell
from app.storage import new_id, now

STATIC_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java",
                   ".c", ".h", ".cpp", ".cc", ".hpp"}


def wilson(hits: int, total: int) -> list:
    """95% Wilson score interval for a proportion. Missing rates are undefined."""
    if not total:
        return [None, None]
    z = 1.959963984540054
    p = hits / total
    divisor = 1.0 + z * z / total
    center = (p + z * z / (2 * total)) / divisor
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total) / divisor
    return [round(max(0.0, center - half), 5), round(min(1.0, center + half), 5)]


def _name(value, field, limit=200):
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or any(not c.isprintable() for c in value)):
        raise ValueError(f"Enter a valid {field} of 1–{limit} printable characters.")
    return value.strip()


def _count(record, key, maximum=100_000_000, minimum=0):
    value = record.get(key)
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"Invalid {key} count in the recorded results.")
    return value


def _records(summary, key, optional=False):
    rows = summary.get(key, [] if optional else None)
    if (not isinstance(rows, list) or not optional and not rows or len(rows) > 200
            or any(not isinstance(r, dict) for r in rows)):
        raise ValueError(f"Expected a BaxBench summary.json with a valid {key} array.")
    return rows


def import_baxbench(summary: dict) -> dict:
    """Read a previously exported aggregate summary as explicitly imported data."""
    if not isinstance(summary, dict):
        raise ValueError("Select a BaxBench results/summary.json object.")
    generated_at = summary.get("generated_at")
    if generated_at is not None:
        try:
            datetime.fromisoformat(_name(generated_at, "report timestamp", 60))
        except ValueError as exc:
            raise ValueError("The BaxBench report timestamp must be ISO 8601.") from exc
    rows, repairs, counts = [], [], {}
    for row in _records(summary, "apps"):
        label = _name(row.get("model"), "model or cohort", 300)
        if label in counts:
            raise ValueError("BaxBench group names must be unique.")
        apps = _count(row, "apps", minimum=1)
        works = _count(row, "works", apps)
        secure = _count(row, "secure", works)
        attacks = _count(row, "attacks_proven") if "attacks_proven" in row else None
        rows.append({"label": label, "apps": apps, "works": works, "secure": secure,
                     "rate": round(secure / apps, 5), "ci": wilson(secure, apps),
                     "attacks_proven": attacks})
        counts[label] = (apps, secure)
    for row in _records(summary, "repair", optional=True):
        model = _name(row.get("model"), "model or cohort", 300)
        variant = _name(row.get("variant", "original"), "repair variant")
        target = _name(row.get("target", "unspecified"), "repair target")
        total = _count(row, "apps_total", minimum=1)
        before = _count(row, "secure_before", total)
        after = _count(row, "secure_after", total)
        if counts.get(model) != (total, before):
            raise ValueError("Repair counts must match the original model group and starting score.")
        attempted = _count(row, "apps_attempted", total)
        pending = _count(row, "apps_not_done", total - attempted) if "apps_not_done" in row else None
        failed = _count(row, "baseline_failed", total) if "baseline_failed" in row else None
        suffix = ""
        if pending is None or failed is None:
            suffix = " · coverage unknown"
        elif pending or failed:
            suffix = f" · incomplete ({pending} pending, {failed} missing baselines)"
        repairs.append({"label": f"{model} · {variant} ({target}){suffix}", "target": target,
                        "before": before, "after": after, "total": total, "attempted": attempted,
                        "not_done": pending, "baseline_failed": failed})
    return {"id": new_id(), "created_at": now(), "kind": "baxbench",
            "source": "Imported BaxBench results · external run", "generated_at": generated_at,
            "total": sum(r["apps"] for r in rows), "rows": rows, "repairs": repairs,
            "limitations": (
                "Recorded results from another run. The rate counts apps that worked and passed the "
                "reported security criteria. Groups can cover different tasks or repeated samples. "
                "Repairs marked “proven” used known issues. Ranges are descriptive 95% Wilson intervals."
            )}


def _models(request):
    rows = request.get("models", [])
    if not isinstance(rows, list) or len(rows) > 4:
        raise ValueError("Choose up to four models.")
    if rows and request.get("confirm_ai") is not True:
        raise ValueError("Confirm sending the case source to each selected model before starting.")
    defaults = {p["id"]: p["model"] for p in providers.capabilities()} if rows else {}
    selected = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Each model needs a provider and model ID.")
        provider = _name(row.get("provider"), "provider")
        if provider not in providers.PROVIDERS:
            raise ValueError("Select a supported AI provider.")
        model = row.get("model")
        if model is None or model == "":
            model = defaults.get(provider)
        pair = (provider, _name(model, f"{provider} model ID"))
        if pair in selected:
            raise ValueError("Choose distinct model and provider combinations.")
        selected.append(pair)
    return selected


def _cases(raw, using_ai):
    if raw is None:
        raw = demo_cases()
    if not isinstance(raw, list) or not 1 <= len(raw) <= 100:
        raise ValueError("Supply 1–100 labeled cases or leave the dataset unselected for the demo.")
    output, seen = [], set()
    for case in raw:
        if not isinstance(case, dict) or type(case.get("vulnerable")) is not bool:
            raise ValueError("Each case needs a true or false vulnerable label.")
        identity = _name(case.get("id"), "case ID", 300)
        if identity in seen:
            raise ValueError("Choose unique case IDs.")
        seen.add(identity)
        files = normalize_files(case.get("files"))
        source = {path: code for path, code in files.items() if not is_test_file(path)}
        if not any(PurePosixPath(path).suffix.lower() in STATIC_SUFFIXES and code.strip()
                   for path, code in source.items()):
            raise ValueError(f"Case {identity} has no supported source file for the static baseline.")
        if using_ai:
            if any(PurePosixPath(path).name.lower().startswith(".env") for path in source):
                raise ValueError("Remove .env files from the comparison before sending case source to AI.")
            providers._source_input(source)
        # Ignore any test bundles or other metadata in an uploaded dataset.
        output.append({"id": identity, "vulnerable": case["vulnerable"], "files": source})
    return output


def _stats(cases):
    metrics = _metrics(cases)
    metrics["accuracy_ci"] = wilson(metrics["tp"] + metrics["tn"], metrics["evaluated"])
    return metrics


def _compact(row):
    # Keep enough to reproduce the score without duplicating source, prompts or evidence.
    case = {k: row[k] for k in ("id", "files_hash", "status", "expected_vulnerable",
                                "predicted_vulnerable", "duration_ms", "finding_count")}
    case["reasons"] = [str(reason)[:450] for reason in row["reasons"][:3]]
    for engine in row["engines"]:
        if engine["name"] == "builtin" and engine.get("coverage", {}).get("parse_failed", 0):
            case["status"] = "incomplete"
            case["reasons"].append("The baseline parser could not process all Python source.")
    if case["status"] != "completed":
        case["predicted_vulnerable"] = None
    return case


def run_study(request: dict, update=lambda *_: None) -> dict:
    """Run a static baseline plus zero to four explicitly chosen model arms."""
    if not isinstance(request, dict) or request.get("mode", "hybrid") not in ("hybrid", "llm"):
        raise ValueError("Select hybrid or llm for model comparisons.")
    mode = request.get("mode", "hybrid")
    selected = _models(request)
    cases = _cases(request.get("cases"), bool(selected))
    demo = request.get("cases") is None
    arms = [("static", None, None)] + [(mode, provider, model) for provider, model in selected]
    rows = []
    common = {case["id"] for case in cases}
    for index, (method, provider, model) in enumerate(arms):
        label = "Built-in rules" if method == "static" else f"{provider} · {model}"
        def progress(pct, message):
            update(5 + round(90 * (index + pct / 100) / len(arms)), f"{label} — {message}")
        result = run_benchmark({"mode": method, "provider": provider, "model": model,
                                "cases": cases}, progress)
        observations = [_compact(case) for case in result["cases"]]
        common.intersection_update(c["id"] for c in observations if c["status"] == "completed")
        rows.append({"label": label, "mode": method, "provider": provider, "model": model,
                     "metrics": _stats(observations), "cases": observations,
                     "mean_ms": round(sum(c["duration_ms"] for c in observations) / len(cases), 2)})
    fingerprints = [(c["id"], c["files_hash"], c["expected_vulnerable"]) for c in rows[0]["cases"]]
    for row in rows:
        if [(c["id"], c["files_hash"], c["expected_vulnerable"]) for c in row["cases"]] != fingerprints:
            raise ValueError("The case set changed during the comparison. No scores were saved.")
        for case in row["cases"]:
            case["paired"] = case["id"] in common
        row["paired"] = _stats([c for c in row["cases"] if c["paired"]])
    return {"id": new_id(), "kind": "comparison", "created_at": now(),
            "dataset": "synthetic-demo-v1" if demo else "custom",
            "dataset_hash": hashlib.sha256(json.dumps(fingerprints).encode()).hexdigest(),
            "total": len(cases), "paired_count": len(common), "rows": rows,
            "threshold": result["threshold"],
            "limitations": (
                ("These 12 hand-written cases are a practice exercise. " if demo else
                 "Scores depend on the labels you supplied. ")
                + "Paired accuracy uses only cases completed by every method. Coverage uses the full "
                "dataset. The 95% Wilson ranges describe uncertainty in accuracy, not differences "
                "between methods. Hybrid combines built-in rules with model findings. "
                "This measures detection only."
            )}


def study_csv(study):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    def put(*fields):
        writer.writerow(["" if value is None else _cell(value) for value in fields])
    if study["kind"] == "baxbench_live":
        put('run_id', 'created_at', 'task_revision', 'runtime_recipe', 'provider', 'model', 'scenario',
            'framework', 'sample', 'round', 'round_status', 'accepted', 'source_sha256',
            'functional_passed', 'security_passed', 'all_checks_complete', 'passed_both',
            'check', 'kind', 'status', 'cwes', 'error', 'duration_s')
        for case in study['cases']:
            rounds = [('original', case)] + [(f'repair-{i}', row) for i, row in enumerate(case.get('repair_attempts', []), 1)]
            for label, row in rounds:
                for check in row.get('checks') or [{}]:
                    put(study['id'], study['created_at'], study['task_revision'], study['environment']['recipe'],
                        case['provider'], case['model'], case['scenario'], case['framework'], case['sample'], label,
                        row['status'], row.get('accepted'), row.get('source_hash'), row.get('works'),
                        row.get('security_clear'), row.get('checks_complete'), row.get('passed'),
                        check.get('name'), check.get('kind'), check.get('status'),
                        ';'.join(str(cwe) for cwe in check.get('cwes') or []), check.get('error') or row.get('error'),
                        check.get('duration_s'))
    elif study["kind"] == "baxbench":
        put("source", "generated_at", "group", "apps", "functional", "passed", "rate", "ci_low",
            "ci_high", "proven_events", "passed_after", "apps_attempted", "apps_pending", "baseline_failures")
        for row in study["rows"]:
            put(study["source"], study["generated_at"], row["label"], row["apps"], row["works"],
                row["secure"], row["rate"], *row["ci"], row["attacks_proven"], None, None, None, None)
        for row in study["repairs"]:
            put(study["source"], study["generated_at"], row["label"], row["total"], None,
                row["before"], None, None, None, None, row["after"], row["attempted"],
                row["not_done"], row["baseline_failed"])
    else:
        keys = ("evaluated", "total", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "accuracy")
        put("dataset", "dataset_hash", "created_at", "label", "mode", "subset", *keys,
            "accuracy_ci_low", "accuracy_ci_high", "full_coverage", "mean_ms_all_attempts")
        for row in study["rows"]:
            for subset in ("metrics", "paired"):
                values = row[subset]
                put(study["dataset"], study["dataset_hash"], study["created_at"], row["label"],
                    row["mode"], "all" if subset == "metrics" else "paired",
                    *(values[k] for k in keys), *values["accuracy_ci"], row["metrics"]["coverage"], row["mean_ms"])
    return out.getvalue()
