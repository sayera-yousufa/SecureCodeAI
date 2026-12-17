# Research CLI: generation, review and evaluation

The scripts complement the interactive application. They create a traceable
corpus across exact generator models and requested code scopes, then evaluate
independently labelled samples. Generation and evaluation are separate commands.

Run these commands from the project root with the backend dependencies installed.
The scripts load the root `.env`; API keys are never written to their output.
Generation and semantic evaluation call external providers and can incur charges.

## 1. Check the synthetic evaluation path

```bash
python scripts/research.py evaluate --dataset demo --mode static --out results/demo-static.json
```

The bundled cases are hand-authored rule checks. Their scores are not published
dataset results and do not establish performance on realistic repositories.

## 2. Configure exact generator models and tasks

Copy `examples/research_models.example.json` to `research_models.json`. Replace
each placeholder with an exact model id available to your account, and remove
providers you are not using. Supported provider ids are `gemini`, `openai`,
`claude`, `huggingface` and `ollama`. Set the corresponding API keys in `.env`.
Model ids in this file override the provider's default model in `.env`.

Each task has an `id`, `requirement`, `language` and `complexity`. Complexity must
be `function`, `file` or `repository`; it describes the requested scope. Inspect
the generated files before treating that scope as an observed property. The
output records both the requested scope and actual source-file counts.

```bash
python scripts/research.py generate --tasks examples/research_tasks.json --models research_models.json --out corpora/generation-review.json
```

A batch contains at most **30 task × model calls**. Calls run sequentially. Each
attempt and completed result is saved atomically. The corpus includes original
and actual submitted requirements, exact provider/model ids, usage as reported
by the provider, elapsed times, source SHA-256 hashes and failure records.

If interrupted, continue only combinations that have never been attempted:

```bash
python scripts/research.py generate --tasks examples/research_tasks.json --models research_models.json --out corpora/generation-review.json --resume
```

Resume requires unchanged task/model configuration bytes. Failed or interrupted
calls are **not automatically retried**; an interrupted provider request may
already have been processed. Choose a new output and explicit configuration for
an intentional new trial. Existing files are not replaced without `--overwrite`.

## 3. Obtain independent labels

Every generated case initially contains:

```json
{
  "vulnerable": null,
  "expected_cwes": [],
  "review": {
    "status": "awaiting_independent_review",
    "reviewer": null,
    "reviewed_at": null,
    "rationale": null
  }
}
```

Copy the corpus to a reviewed file. An independent reviewer should inspect
functionality and security, record rationale and evidence, and set `vulnerable`
to a JSON boolean (`true` or `false`). Record relevant CWEs where established.
Keep uncertain cases out of the scored corpus until adjudication. The evaluator
rejects null labels before making any model calls. It cannot verify that a human
review actually happened; provenance remains the researcher's responsibility.

Do not use the generating model's own security opinion as ground truth. The CLI
never derives labels from generated code, generated tests or detector findings.

For `hybrid_tests`, add an independently reviewed `security_tests` mapping to each
case, using new `tests/test_*.py` paths. These files must not replace existing
repository files. Docker and the prebuilt sandbox image are required. Missing
tests, unavailable tools and execution errors make cases incomplete; they do
not become correct negative predictions.

## 4. Evaluate the same reviewed corpus in each mode

```bash
python scripts/research.py evaluate --dataset corpora/reviewed.json --mode static --out results/static.json
python scripts/research.py evaluate --dataset corpora/reviewed.json --mode llm --provider gemini --model YOUR_EVALUATOR_MODEL --out results/llm.json
python scripts/research.py evaluate --dataset corpora/reviewed.json --mode hybrid --provider gemini --model YOUR_EVALUATOR_MODEL --out results/hybrid.json
python scripts/research.py evaluate --dataset corpora/reviewed.json --mode hybrid_tests --provider gemini --model YOUR_EVALUATOR_MODEL --out results/hybrid-tests.json
```

The benchmark reports sample-level TP, FP, TN, FN, precision, recall, F1,
accuracy and evaluation coverage, plus grouping by generator and complexity.
The static research baseline uses the built-in AST/lexical analyzer. `hybrid`
unions its findings with the semantic reviewer. `hybrid_tests` also incorporates
reviewed security-test assertion failures. This research command does not turn
on Bandit, Semgrep or dependency adapters; those are separate application scan
stages. Describe the actual engine combination in any paper.

Unavailable required engines and ambiguous runtime failures are excluded from
classification metrics and listed as incomplete. Compare modes on the same
eligible case set; do not attribute improvements to different coverage. Preserve
all exported JSON files, exact model ids and input corpus hashes.

## 5. Convert a local labelled CSV or JSONL sample

The import helper reads existing local data. It performs no download and makes
no assumption that a file is a genuine release of BigVul, DiverseVul or CVEfixes.
Respect the source dataset's licence and verify provenance yourself.

For a CSV with columns `sample_id`, `func`, `target` and `project`:

```bash
python scripts/import_dataset.py --input local-samples.csv --code-column func --label-column target --id-column sample_id --project-column project --language c --limit 100 --out corpora/imported-reviewed.json
```

JSONL uses the same options. TSV is also supported. Default labels are `1` for
vulnerable and `0` for non-vulnerable; boolean `true`/`false` also work. For other
labels, specify `--positive-label` and `--negative-label` explicitly. Optional
`--filename-column` retains a source path; `--cwe-column` retains a CWE array or
comma-separated CWE values. The importer rejects invalid labels and unsafe paths.

The limit must be **1–100** records, with at most **16 MB** of source in a scored
sample. One row becomes one source-file case; missing repository context is not
reconstructed. Repository identifiers are retained as `repository` and `group_id`
for leakage-aware splitting. Without `--project-column`, no repository grouping
is inferred. All related versions, functions and generated variants of a task
should remain in the same split.

```bash
python scripts/research.py evaluate --dataset corpora/imported-reviewed.json --mode static --out results/imported-static.json
```

Imported labels are copied from the supplied source. The importer does not
independently establish their correctness. C/C++ detection in this release is
lexical and limited; it is not a replacement for a compiler-based analyzer.
