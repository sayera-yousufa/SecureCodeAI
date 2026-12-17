# Architecture and implementation decisions

## End-to-end path

```mermaid
flowchart TD
  A[Requirement or uploaded repository] --> B[Immutable source snapshot]
  B --> C[Static and dependency analysis]
  B --> D[Optional semantic model review]
  C --> E[Normalized evidence report]
  D --> E
  E --> F[Deterministic or LLM patch proposal]
  F --> G[Candidate syntax and security re-scan]
  F --> H[Original regression baseline]
  F --> L[Original with added checks]
  F --> I[Candidate with the same checks]
  L --> J[Validation decision]
  H --> J[Validation decision]
  I --> J
  G --> J
  J --> K[Reviewed apply to a new revision]
  J -->|Optional AI retry| F
```

The frontend is React with a locally bundled production build. FastAPI serves the UI and JSON endpoints on one origin. There is no frontend API key, CDN dependency, separate development server requirement or permissive CORS policy.

## Persistence and jobs

The database adapter supports SQLite and PostgreSQL through parameterized queries. The small schema uses relational identity/indexing and JSON payloads for versioned evidence. This makes analyzer output extensible without pretending that every tool emits the same schema.

| Table | Stored data |
| --- | --- |
| `projects` | Current files, language, name, revision and creation/update times |
| `artifacts` | Scans, proposals with original snapshots, test bundles, generation metadata and benchmark results |
| `jobs` | Queued/running/completed/failed status, progress, results and sanitized errors |

Each worker operates on an in-memory source snapshot captured when its action begins. Source hashes use sorted UTF-8 JSON and SHA-256. Updates use a database compare-and-swap on the expected project revision. An unapplied proposal does not modify current source. Original source is retained inside the proposal artifact.

The process runs at most three worker tasks and queues at most twelve tasks. Jobs interrupted by a server restart become failed with a readable explanation. This release is intentionally one application process, not a distributed task system. A production multi-user version would use separate authentication, tenant isolation and a durable external worker queue.

## Analysis layers

### Built-in source analysis

Python files are parsed with `ast` and are never imported by the host scanner. The analyzer recognizes imported aliases, basic local data flow and conservative SQLite provenance. Fourteen rule families cover dynamic SQL, code execution, shell execution, deserialization, YAML loading, embedded credentials, weak hashing, disabled TLS, debug mode, path traversal candidates, SSRF candidates, insecure randomness, unsafe temporary names and authorization assertions.

JavaScript/TypeScript/Java/C/C++ receive explicitly labeled lexical candidate analysis. JavaScript syntax is checked with Node's parse-only operation where supported. TypeScript/JSX and other unsupported syntax scopes are reported as skipped rather than passed. The scanner is not a complete interprocedural taint analysis engine.

### External static analysis

Bandit is an independent Python AST plugin engine. Semgrep uses a bundled local rule pack, not an automatically downloaded registry configuration. Both run in bounded subprocesses with fixed arguments and controlled environment variables. Submitted tool configuration, package scripts and suppression comments do not silently control these analyses.

Finding normalization preserves rule/source identity and raw stage records. Cross-engine display deduplication groups file/line/CWE matches; it retains multiple supporting sources. This is a presentation convenience, not a statistical claim that all engines are independent.

### Semantic model review

REST adapters support OpenAI Responses, Gemini generateContent, Claude Messages, Hugging Face chat completions and Ollama. Requirements and source are encoded as data in prompts. Responses must match the expected file/finding structure; invalid source paths, nonexistent locations and incomplete output are rejected. Model suggestions do not execute commands or approve their own patches.

Provider credentials remain in backend environment configuration. Local model discovery reads Ollama tags, and a user can save an installed model as the default without restarting. A per-action model takes precedence over the saved selection. Setup diagnostics distinguish local service availability from missing models or Docker images. Calls have bounded input/output, configurable time limits and no automatic retry. Failed LLM analysis is recorded as a failed stage while preserving completed local findings. Generation/repair failures do not partially apply files.

### Dependencies

The inventory parses supported requirements, Python project/lock metadata, package.json and npm lockfiles. It distinguishes exact versions from unresolved ranges, direct URLs and unresolvable entries. Online OSV requests query exact names/versions; optional pip-audit and npm audit add independent advisory records.

No submitted dependency is installed. pip-audit disables pip and dependency resolution; npm audit receives a sanitized lockfile with lifecycle scripts disabled. A missing lockfile can leave transitive dependencies unknown even when all declared exact pins were queried. The report states this scope.

## Repair semantics

Deterministic patches use source spans, preserving formatting and comments outside the changed expressions. SQLite fixes require a traceable sqlite3 connection/cursor and a recognized quoted-value context; they do not guess placeholder syntax for an unknown database driver or replace interpolated identifiers. YAML, TLS and debug transformations are similarly narrow.

The broader LLM path can return complete changed files. Omitted originals are retained, and original regression tests cannot be replaced. This is still a proposal: it must enter the same validation path as a deterministic change.

The public API preservation check covers top-level Python functions/classes and public methods using AST signatures. It is not a full API compatibility check for other languages. Behavioral tests remain necessary to assess functional equivalence.

## Independent validation and acceptance

Validation re-runs analysis on the candidate snapshot, records syntax results, compares finding multisets by file/CWE to avoid treating line shifts as repairs, and checks coverage against the baseline. A scanner that completed before but fails afterward cannot establish a resolved finding.

The original regression suite must pass first. The runner checks both original and proposed code with the same frozen bundle of additional tests. It compares test identifiers, files and individual outcomes. A qualifying assertion must fail on the original and pass on the proposal, with the existing tests preserved. Missing or skipped checks, collisions, different test sets and incomplete reports prevent verification. The independent checks belong to the SQLite teaching fixture. User-supplied and AI-generated tests require explicit review and retain their own provenance.

Optional triage labels help the reviewer prioritize findings. The original findings remain in the report and validation. Repair retries can use up to three AI proposals. Each attempt starts from the same source and uses the same tests. The retry request contains a short summary of failed checks. A reviewer decides whether to accept a change.

The research view has a detector-comparison path and a live BaxBench path. Detector comparisons use the same source cases across methods and compute paired scores only on cases completed by all methods. BaxBench uses the packaged task specifications, generates fresh applications with a chosen model, and runs the task's functional and security checks in a dedicated Docker image. Results and source hashes are saved after each operation. Repair uses test feedback, keeps the original source and reruns the same packaged checks. See [Studies](STUDIES.md) for methodology, runtime adaptations and inclusion criteria.

Local source-policy checks parse code without running it. They are useful checks, but intentionally do not count as independent behavioral execution. Docker is the only runtime path. A missing image or Docker daemon is a blocked result, never a pass.

Applying a proposal requires the same revision and candidate hash that were validated. Failed proposals cannot be approved through the normal endpoint. Partial proposals require explicit acknowledgement; the saved artifact records that fact. Candidate scans are tagged `scope=candidate` so they do not replace the current-project scan in the UI.

## Coverage limits

This implementation is strongest for small Python repositories. The current project bounds are 300 text files, 1 MB per file and 8 MB of source. LLM actions are bounded separately to 100 files and 1.5 MB before provider token limits apply. Runtime execution in the workbench uses Python pytest. The separate BaxBench runtime supports the included Python Flask and FastAPI web applications. Node checks JavaScript syntax and executes the bundled JavaScript review lab via pytest in Docker. General npm project test runners are outside the current scope.

The architecture is extensible through engine functions and shared finding/stage records. A distributed worker, language-specific compiler runtime, richer taint analysis or additional regression framework would require separate implementation and validation.
