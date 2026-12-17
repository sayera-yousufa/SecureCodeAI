#!/usr/bin/env python3
"""Generate an unlabelled review corpus, or evaluate independently labelled cases.

Run from any directory. API calls use the project's .env through app.config.
Generation never executes source, assigns vulnerability labels, or retries calls.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app import __version__, config  # noqa: E402,F401; loads the project's .env
from app.benchmark import run_benchmark  # noqa: E402
from app.engines import providers  # noqa: E402
from app.files import files_hash, normalize_files, is_test_file  # noqa: E402
from app.storage import now, new_id  # noqa: E402

SCHEMA = "securecodeai.review-corpus.v1"
MAX_JSON_BYTES = 64_000_000
LANGUAGES = {"python", "javascript", "typescript", "java", "c", "cpp"}
SCOPES = {
    "function": "Implement one public function in one source module. Keep any tests and README separate from the function.",
    "file": "Implement a cohesive single source module with the necessary functions/classes. Keep tests and README separate.",
    "repository": "Implement a small multi-file repository with meaningful cross-file interfaces, tests and a README.",
}


def read_json(path, maximum=MAX_JSON_BYTES):
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"Input file does not exist: {path}")
    if path.stat().st_size > maximum:
        raise ValueError(f"Input file exceeds the {maximum:,}-byte limit: {path.name}")
    raw = path.read_bytes()
    try:
        return json.loads(raw.decode("utf-8-sig")), hashlib.sha256(raw).hexdigest()
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Input must be UTF-8 JSON: {path.name}") from exc


def atomic_json(path, value):
    """A crash leaves either the old checkpoint or the complete new checkpoint."""
    path = Path(path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                         prefix=f".{path.name}.", suffix=".tmp", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def _safe_text(value, label, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 for c in value):
        raise ValueError(f"{label} must be nonempty text of at most {limit} characters without control characters.")
    return value.strip()


def load_generation_inputs(task_path, model_path):
    tasks, task_hash = read_json(task_path, 2_000_000)
    models, model_hash = read_json(model_path, 100_000)
    if not isinstance(tasks, list) or not tasks:
        raise ValueError("Tasks JSON must be a nonempty array of task objects.")
    if not isinstance(models, list) or not models:
        raise ValueError("Models JSON must be a nonempty array of {provider, model} objects.")
    if len(tasks) * len(models) > 30:
        raise ValueError("A generation batch is limited to 30 task × model calls. Split larger studies into explicit batches.")
    task_ids, model_ids = set(), set()
    for task in tasks:
        if not isinstance(task, dict):
            raise ValueError("Every task must be an object.")
        if set(task) != {"id", "requirement", "language", "complexity"}:
            raise ValueError("Each task must contain exactly id, requirement, language and complexity.")
        task_id = task.get("id")
        if not isinstance(task_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", task_id) or task_id in task_ids:
            raise ValueError("Task ids must be unique, 1–80 letters/digits/underscores/hyphens.")
        task_ids.add(task_id)
        requirement = task.get("requirement")
        if not isinstance(requirement, str) or not 5 <= len(requirement) <= 15000:
            raise ValueError(f"{task_id}: requirement must contain 5–15000 characters.")
        if task.get("language") not in LANGUAGES:
            raise ValueError(f"{task_id}: choose language from {', '.join(sorted(LANGUAGES))}.")
        if task.get("complexity") not in SCOPES:
            raise ValueError(f"{task_id}: complexity must be function, file or repository.")
    for model in models:
        if not isinstance(model, dict) or set(model) != {"provider", "model"}:
            raise ValueError("Model entries must contain only provider and model. Put API keys in .env, never in the model list.")
        if model.get("provider") not in providers.PROVIDERS:
            raise ValueError("Each model requires a supported provider: " + ", ".join(providers.PROVIDERS))
        model["model"] = _safe_text(model.get("model"), "Model id", 240)
        if model["model"].startswith("REPLACE_"):
            raise ValueError("Replace example model placeholders with exact model ids available to your account.")
        pair = (model["provider"], model["model"])
        if pair in model_ids:
            raise ValueError("Duplicate provider/model pairs are not allowed in one batch.")
        model_ids.add(pair)
    return tasks, models, task_hash, model_hash


def _attempt_key(task, model):
    raw = json.dumps([task["id"], model["provider"], model["model"]], separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


def generate(args):
    tasks, models, task_hash, model_hash = load_generation_inputs(args.tasks, args.models)
    output_path = Path(args.out).expanduser().resolve()
    if output_path in {Path(args.tasks).resolve(), Path(args.models).resolve()}:
        raise ValueError("The output must be separate from the task and model configurations.")
    if args.resume:
        corpus, _ = read_json(output_path)
        if not isinstance(corpus, dict) or corpus.get("schema") != SCHEMA:
            raise ValueError("--resume requires a checkpoint produced by this generation command.")
        if corpus.get("tasks_sha256") != task_hash or corpus.get("models_sha256") != model_hash:
            raise ValueError("Task/model files changed. Resume requires the exact same configuration bytes.")
        if not all(isinstance(corpus.get(k), list) for k in ("cases", "failures", "attempts")):
            raise ValueError("Checkpoint is malformed.")
        if any(not isinstance(item, dict) for key in ("cases", "failures", "attempts") for item in corpus[key]):
            raise ValueError("Checkpoint entries must be objects.")
        # A request interrupted after submission may already have incurred a charge.
        # Never replay an ambiguous request merely because its result was not saved.
        for attempt in corpus["attempts"]:
            if attempt.get("status") == "started":
                attempt.update(status="interrupted", message="Previous request outcome is unknown; it was not retried.")
    else:
        if output_path.exists() and not args.overwrite:
            raise ValueError("Output already exists. Use --resume to continue unattempted cases, or choose a new --out path.")
        corpus = {
            "schema": SCHEMA, "run_id": new_id(), "created_at": now(), "updated_at": now(),
            "software_version": __version__, "python_version": platform.python_version(),
            "tasks_file": Path(args.tasks).name, "models_file": Path(args.models).name,
            "tasks_sha256": task_hash, "models_sha256": model_hash,
            "tasks": tasks, "models": models, "cases": [], "failures": [], "attempts": [],
            "label_policy": "vulnerable=null until independent human review. The generating model is never used as ground truth.",
            "limitations": "Requested scope is recorded separately from observed file counts. Review scope and functionality before labeling. No code was executed by generation.",
        }
    attempted = {a.get("key") for a in corpus["attempts"]}
    total = len(tasks) * len(models)
    atomic_json(output_path, corpus)
    for task in tasks:
        for model in models:
            key = _attempt_key(task, model)
            if key in attempted:
                continue
            index = len(corpus["attempts"]) + 1
            print(f"[{index}/{total}] {task['id']} -> {model['provider']}:{model['model']}", flush=True)
            attempt = {"key": key, "task_id": task["id"], **model, "started_at": now(), "status": "started"}
            corpus["attempts"].append(attempt)
            corpus["updated_at"] = now()
            atomic_json(output_path, corpus)
            started = time.monotonic()
            prompt = task["requirement"] + "\n\nBenchmark scope: " + SCOPES[task["complexity"]]
            try:
                output = providers.generate(prompt, task["language"], model["provider"], model["model"])
                files = normalize_files(output["files"])
                completed = now()
                case = {
                    "id": f"{task['id']}-{key}", "task_id": task["id"],
                    "files": files, "files_hash": files_hash(files),
                    "generator": f"{output['provider']}:{output['model']}",
                    "provider": output["provider"], "model": output["model"],
                    "language": task["language"], "complexity": task["complexity"],
                    "complexity_basis": "requested_scope; independently verify before evaluation",
                    "requirement": task["requirement"], "generation_requirement": prompt,
                    "vulnerable": None, "expected_cwes": [],
                    "review": {"status": "awaiting_independent_review", "reviewer": None, "reviewed_at": None, "rationale": None},
                    "group_id": task["id"], "repository": None,
                    "generation": {"attempt_key": key, "generated_at": completed,
                                   "duration_ms": round((time.monotonic() - started) * 1000, 2),
                                   "usage": output.get("usage", {}), "explanation": output.get("explanation", ""),
                                   "file_count": len(files),
                                   "source_file_count": sum(Path(p).suffix.lower() in {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".c", ".cpp", ".h", ".hpp"} and not is_test_file(p) for p in files)},
                }
                corpus["cases"].append(case)
                attempt.update(status="completed", completed_at=completed, case_id=case["id"])
                print(f"  Saved {len(files)} files. Label awaits independent review.", flush=True)
            except KeyboardInterrupt:
                attempt.update(status="interrupted", message="Request interrupted; no automatic retry. The provider may have received the request.")
                corpus["updated_at"] = now()
                atomic_json(output_path, corpus)
                raise
            except Exception as exc:
                message = str(exc) if isinstance(exc, (providers.ProviderError, ValueError)) else f"Unexpected {type(exc).__name__}; inspect local configuration."
                failure = {"task_id": task["id"], **model, "attempt_key": key, "failed_at": now(),
                           "duration_ms": round((time.monotonic() - started) * 1000, 2), "message": message}
                corpus["failures"].append(failure)
                attempt.update(status="failed", completed_at=now(), message=message)
                print(f"  Failed: {message}", file=sys.stderr, flush=True)
            corpus["updated_at"] = now()
            atomic_json(output_path, corpus)
    complete = sum(a.get("status") == "completed" for a in corpus["attempts"])
    incomplete = sum(a.get("status") != "completed" for a in corpus["attempts"])
    print(f"Saved {complete} generated cases and {incomplete} failed/interrupted attempts to {output_path}")
    print("Independently review each case, set vulnerable to true/false, record the review, then run evaluate.")
    return 1 if incomplete else 0


def load_reviewed_cases(path):
    raw, digest = read_json(path)
    cases = raw.get("cases") if isinstance(raw, dict) else raw
    if not isinstance(cases, list) or not 1 <= len(cases) <= 100:
        raise ValueError("Dataset must be a list, or an object with cases, containing 1–100 labeled samples.")
    identifiers, total_bytes = set(), 0
    for case in cases:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str) or not case["id"] or case["id"] in identifiers:
            raise ValueError("Each case requires a unique, nonempty string id.")
        identifiers.add(case["id"])
        if type(case.get("vulnerable")) is not bool:
            raise ValueError(f"Case {case['id']!r} has no boolean ground-truth label. Null/unreviewed labels cannot be evaluated.")
        files = normalize_files(case.get("files", {}))
        total_bytes += sum(len(content.encode("utf-8")) for content in files.values())
        if total_bytes > 16_000_000:
            raise ValueError("Dataset source exceeds the 16 MB evaluation limit.")
        if not isinstance(case.get("generator", "unspecified"), str) or not isinstance(case.get("complexity", "unspecified"), str):
            raise ValueError("Generator and complexity metadata must be strings.")
        cwes = case.get("expected_cwes", [])
        if not isinstance(cwes, list) or any(not isinstance(cwe, str) or not re.fullmatch(r"CWE-\d+", cwe) for cwe in cwes):
            raise ValueError(f"Case {case['id']!r} expected_cwes must be a list such as ['CWE-89'].")
    return cases, digest, raw


def evaluate(args):
    output_path = Path(args.out).expanduser().resolve()
    if output_path.exists() and not args.overwrite:
        raise ValueError("Output already exists. Choose a new --out path or explicitly use --overwrite.")
    request = {"mode": args.mode, "provider": args.provider, "model": args.model}
    if args.dataset == "demo":
        provenance = {"dataset": "synthetic-demo-v1", "source_sha256": None,
                      "warning": "Hand-authored sanity checks; not a published dataset or generalization result."}
        cases = []
    else:
        if output_path == Path(args.dataset).expanduser().resolve():
            raise ValueError("Evaluation output must be separate from the input dataset.")
        cases, digest, raw = load_reviewed_cases(args.dataset)
        request["cases"] = cases
        provenance = {"file": Path(args.dataset).name, "source_sha256": digest,
                      "schema": raw.get("schema") if isinstance(raw, dict) else None,
                      "case_provenance": [{key: case.get(key) for key in
                          ("id", "task_id", "repository", "group_id", "language", "requirement", "generation", "review", "source_metadata")}
                          for case in cases]}
    def progress(percent, message):
        print(f"[{percent:3d}%] {message}", flush=True)
    result = run_benchmark(request, progress)
    result["reproducibility"] = {"software_version": __version__, "python_version": platform.python_version(),
                                 "evaluated_at": now(), "input": provenance}
    atomic_json(output_path, result)
    metrics = result["metrics"]
    print(f"Saved {metrics['evaluated']}/{metrics['total']} evaluable cases to {output_path}")
    print(json.dumps(metrics, indent=2))
    if metrics["incomplete"]:
        print("Incomplete cases are excluded from accuracy metrics. Read each case's reasons before comparing modes.")
    return 0


def parser():
    command = argparse.ArgumentParser(description=__doc__)
    sub = command.add_subparsers(dest="command", required=True)
    generate_parser = sub.add_parser("generate", help="Generate up to 30 task/model outputs with null review labels.")
    generate_parser.add_argument("--tasks", required=True, help="JSON list of requirement tasks.")
    generate_parser.add_argument("--models", required=True, help="JSON list of exact provider/model identifiers.")
    generate_parser.add_argument("--out", required=True, help="Output/checkpoint JSON path.")
    group = generate_parser.add_mutually_exclusive_group()
    group.add_argument("--resume", action="store_true", help="Continue only unattempted task/model combinations; failed/interrupted calls are not retried.")
    group.add_argument("--overwrite", action="store_true", help="Explicitly replace an existing output corpus.")
    generate_parser.set_defaults(function=generate)
    evaluate_parser = sub.add_parser("evaluate", help="Evaluate human-reviewed boolean labels with a chosen detector mode.")
    evaluate_parser.add_argument("--dataset", required=True, help="Reviewed JSON corpus path, or 'demo' for synthetic sanity checks.")
    evaluate_parser.add_argument("--mode", choices=("static", "llm", "hybrid", "hybrid_tests"), default="static")
    evaluate_parser.add_argument("--provider", choices=tuple(providers.PROVIDERS), default="gemini")
    evaluate_parser.add_argument("--model", help="Exact evaluator model id; otherwise use its .env setting.")
    evaluate_parser.add_argument("--out", required=True)
    evaluate_parser.add_argument("--overwrite", action="store_true")
    evaluate_parser.set_defaults(function=evaluate)
    return command


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        return args.function(args)
    except KeyboardInterrupt:
        print("Interrupted. Saved generation checkpoints remain available; no automatic retry occurred.", file=sys.stderr)
        return 130
    except (ValueError, OSError) as exc:
        print("Error: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
