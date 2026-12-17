# Research protocol

## Questions supported by the implementation

**Detection question:** Does combining deterministic static analysis, semantic LLM review and independent security tests improve vulnerability detection compared with the individual techniques on the same independently labeled samples?

**Generation question:** How do different code-generation models vary in vulnerability rates and repair outcomes as requirements grow from functions to files to repositories?

The application makes these experiments reproducible; the included toy cases do not answer these research questions by themselves.

## Separate the generator, detector and verifier

Record a generator model and requirement for each sample. A detector can be a different model; do not silently assume the model can fairly judge its own outputs. Keep ground-truth labels outside detector prompts. Human reviewers and independently maintained security tests establish the reference labels, with disagreements recorded and adjudicated.

The multi-model corpus tool records generated source, exact source hash, model ID, usage, prompt/task metadata and generation errors. New samples have `vulnerable: null`. They cannot enter evaluation until someone supplies a boolean label. Failures/timeouts remain failures; the script does not replace them with fabricated source.

## Suggested design

Choose a manageable set of tasks covering SQL injection, command injection, unsafe deserialization, access control, path handling, secrets and dependency handling. For each task, specify the intended benign behavior and an independent adversarial-input test. Use function, file and multi-file versions of comparable requirements.

Run each generator using the same task descriptions and comparable output budgets. Record the exact provider/model/version available to the account, date, retries, usage and latency. Repeat stochastic generations if resources permit; retain every attempt and group repeated generations from one task in analysis.

Freeze the resulting corpus before comparing detector modes. Preserve a held-out repository/task split. Do not place near-duplicate functions, the vulnerable/fixed variants of one case, or code from the same repository on both sides of a calibration/evaluation split. If a public dataset supplies only fragments, do not imply those fragments are complete executable repositories.

For public vulnerability datasets, follow their actual release format, license and label definitions. BigVul and DiverseVul are primarily C/C++ source data, whereas this release has stronger Python analysis and pytest runtime execution plus a dedicated JavaScript lab. Comparing those data directly against the Python demo would not be a fair runtime benchmark. CVEfixes provides linked repository/commit/file/method information and requires dataset-specific reconstruction work for runnable projects.

## Modes and measurement unit

| Mode | Detection evidence |
| --- | --- |
| `static` | Built-in source rules, with their stated coverage |
| `llm` | Selected semantic-review model |
| `hybrid` | Union of static and LLM findings |
| `hybrid_tests` | Hybrid findings plus failing independent security properties in Docker |

The implemented confusion matrix measures **one binary prediction per labeled sample/repository**. A finding qualifies at medium-or-higher severity and confidence >=0.65. Expected CWE metadata is retained but does not enter detector input. This implementation does not claim a CWE-matched finding/localization metric.

For security-test evidence, the benchmark executes the supplied independent security tests rather than the repository's ordinary regression suite. An assertion failure can add a security signal; import errors, missing runtime support, timeouts or unavailable tools make the case incomplete. Do not write security tests that fail for unrelated functionality and then interpret their failure as a confirmed vulnerability.

The following formulas apply to **completed** cases:

```text
Precision = TP / (TP + FP)
Recall    = TP / (TP + FN)
F1        = 2TP / (2TP + FP + FN)
Accuracy  = (TP + TN) / completed_cases
Coverage  = completed_cases / all_cases
```

A zero denominator produces `null`, not an invented zero or perfect score. Missing required model output or tests exclude a case from the confusion matrix and reduce coverage. Compare modes on a common completed-case subset as well as reporting their full coverage; otherwise selective provider failures can bias a headline F1 score.

Example: if TP=8, FP=2, FN=4 and TN=6, precision is 0.80, recall is about 0.667, F1 is about 0.727 and accuracy is 0.70. If only 20 of 25 planned cases completed, coverage is 0.80 and those five missing cases must be reported.

## Repair evaluation

Keep the original regression tests frozen. Generate repair proposals from recorded findings, then use independent holdout security tests to avoid only testing the same visible examples used by the repair prompt. Report:

- Proposal availability and generation failures.
- Syntax pass rate and API-preservation failures.
- Targeted findings removed under consistent engine coverage.
- Newly introduced findings.
- Original baseline validity and candidate regression pass rate.
- Security-test pass rate.
- Fully verified versus partial versus failed outcomes.
- Human-reviewed functional correctness where automated tests are insufficient.

Do not treat removal of a warning alone as a successful security repair. The application already blocks deleted tests/source and mismatched candidate revisions, but finite tests cannot establish semantic equivalence.

## Threats to validity

Static and LLM findings are correlated, so an increased union recall may also increase false positives. Synthetic cases are aligned with the implemented rules and can produce perfect sanity-check scores without generalizing. Public labels may be noisy, fixed variants may contain other flaws, and models may have seen public source during training. Project language and fragment-versus-repository scope matter. Provider outages and rate limits affect coverage and cost. LLM-generated tests may repeat the model's original blind spots. The local Docker harness is not a tamper-proof execution oracle.

For a paper, add independent adjudication, per-CWE/per-language analysis, paired statistical comparisons and uncertainty intervals computed with the right grouping unit (typically task or repository rather than every near-duplicate function). Report full prompts, source hashes, tool versions, rule configuration and exclusion reasons. These are research steps; the software does not fabricate them.

## Included dataset

`synthetic-demo-v1` contains twelve hand-authored examples: vulnerable and control versions for SQL, YAML, eval, shell execution, TLS and debug mode. Only the SQL pair includes runnable independent security tests out of the box. Running `hybrid_tests` on the whole demo must therefore report incomplete coverage for the other ten cases, even when a model and Docker are configured.

Use `scripts/research.py` and `scripts/import_dataset.py` for your own corpora. Exact command examples are in `RESEARCH_CLI.md`.
