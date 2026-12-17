# Release checks for 2.1

The Python 3.12 test suite passed 216 tests. One opt-in Docker integration test was skipped. The frontend was built and exercised in Chromium, including desktop and narrow layouts, local model selection, the five checks, the JavaScript lab and the 12-case comparison.

The JavaScript lab was checked with Node.js and pytest using the packaged lab code and a temporary test runner with local paths. Three feature tests passed before the fix. Four added assertions failed on the original. All seven passed on the local proposal. The three built-in warnings cleared. This check used a controlled fixture outside Docker. The application itself has no host fallback for submitted code.

The benchmark UI was exercised with simulated model and container responses for generation, repair, download, detector comparison and stop/resume. Ollama discovery used a test service. No benchmark scores or example run histories are included. No live Docker engine, actual Ollama model, Windows desktop, PostgreSQL service or remote CI run was available for release testing.

## Recheck with Docker

After setting up the runtime image, run `python scripts/ci_sandbox.py` to exercise both bundled repair labs. Run `python scripts/baxbench_smoke.py --prepare` for the fixed Calculator control. These commands use the configured application Python environment. The GitHub workflow includes both runtime checks.
