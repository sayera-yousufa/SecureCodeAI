# Security model

SecureCodeAI is a local, single-user research and development tool. Its output is evidence for review, not certification that arbitrary code is secure.

## Trust boundaries

The host parses source and dependency metadata but does not import or execute submitted application code. AI provider calls are outbound requests selected by the user. Runtime checks execute only in explicitly prepared Docker images. Core repair checks and BaxBench checks use separate images. Database access and source export remain local unless the operator changes hosting configuration.

The API binds to localhost through the supplied launcher. Requests have bounded bodies, same-origin mutation checks and an allowed-host list. An optional bearer token supports an explicitly configured nonlocal deployment. This is not an enterprise authentication/authorization system. The local filesystem/database must be protected by the workstation account.

ZIP entries are validated without extracting the uploaded archive. Absolute paths, traversal, symlinks, encrypted entries, duplicate names, file/directory collisions and nonportable filename collisions are rejected. Count and byte limits protect against common archive expansion problems. Generated file paths pass the same project normalization before storage.

Reports escape HTML and protect spreadsheet cells against formula interpretation. Credentials are not exposed through provider health responses or raw provider errors. Hardcoded credential evidence is redacted by the built-in analyzer and relevant Bandit mappings; full source snapshots may still contain submitted secrets, so exports and databases require appropriate handling.

## Runtime sandbox

Core pytest repair validation uses a non-root user, no network, read-only root, dropped capabilities, no host mounts, bounded tmpfs, one CPU, a memory/PID limit, bounded output and a wall-time deadline. The host forcibly removes the named test container after completion or timeout. The Docker socket is never exposed inside the test container.

The supplied image is built before submitted source is provided. Submitted package manifests do not trigger an installation. To add project dependencies, the operator reviews and updates the image deliberately.

Docker shares the host kernel and the test process executes arbitrary Python or JavaScript. Treat this as a local development isolation layer, not a hostile multi-tenant service. For public execution of adversarial code, use a dedicated disposable worker or VM boundary, stronger isolation, authentication, egress enforcement and operational controls.

### BaxBench runtime

BaxBench uses a separate image with the packaged task checks and fixed framework dependencies. Each check receives one generated Python application through standard input and runs in a fresh container. The image is selected by its immutable digest and recipe label. The root filesystem and benchmark files are read-only. Container networking and host mounts are disabled, capabilities are dropped, and time, memory and process limits apply. Explicit temporary mounts support the benchmark fixtures.

The generated application and harness share a container and run as container UID 0 with Linux capabilities dropped. A hostile application could interfere with the checks. Use a dedicated disposable machine for untrusted workloads. Results are experimental and cannot certify hostile code.

The packaged tests need compatibility with their original container assumptions. The local adapter and runtime changes are documented in the BaxBench notices. App startup failures, test errors, missing reports and timeouts stay visible. These outcomes cannot become a successful security result through an absent warning. The source snapshot and completed results are saved so an interrupted run can resume without silently generating a replacement sample.

### Test-result integrity

The runner records JUnit counts and test identities, uses a private report name, and preserves original tests at the orchestration layer. However, intentionally malicious submitted Python can manipulate its own imports, pytest hooks, process or report. A passing result is therefore not a tamper-proof oracle. Review test quality and keep independently maintained holdout tests when drawing research conclusions. Generated tests can miss a flaw even when their execution is honest.

## Provider and dependency requests

Explicit LLM actions send source/requirements to the selected provider. Online dependency audits send package identity/version data to OSV or package advisory services. The UI labels these choices. The app does not fetch arbitrary repository URLs or execute model-proposed commands. Explicit setup actions build fixed images from the shipped Dockerfiles and download their dependencies. Uploaded projects cannot choose a build command or trigger package installation. Provider selection remains explicit.

API keys belong in backend environment variables or `.env`, which is excluded from source packaging. The selected local Ollama model is stored in data/local-settings.json. Status discovery only reads local model metadata and does not start inference or download weights. Use `.env.example` for configuration shape. No secret belongs in React assets.

## Known functional boundaries

- Static patterns have false positives and false negatives. Other languages have less coverage than Python.
- A source-policy check is not a behavioral regression test.
- No findings from a partial scan are not evidence of a clean full scan.
- A dependency inventory or successful exact-pin query does not establish package authenticity or complete transitive coverage.
- A heuristic risk score is not CVSS.
- An unchanged function signature does not establish unchanged semantics.
- The background queue is single-process; multiple web workers are not supported for this implementation.
- A public or team deployment requires a separate deployment security design.

For a defect, include a minimal reproduction without real credentials, the affected engine, exact version and the exported stage/validation result.
