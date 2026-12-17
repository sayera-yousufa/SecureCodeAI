# SecureCodeAI 2.1

A local code review workspace for PROJECT SERA. The guided workflow scans a project, prepares a change, compares results and waits for human approval. The advanced views support AI review, test inspection and controlled research.

## Launch

On Windows, extract the ZIP to a fresh folder and double-click **start_windows.bat**. Use Python 3.12, or Python 3.11. On macOS and Linux, open a terminal in the extracted folder and run `bash start.sh`. The first launch downloads Python packages. The React frontend is already built. Keep the terminal open and visit [the workbench](http://127.0.0.1:8000/) if the browser does not open. Stop with Ctrl+C.

For a manual setup on Windows, run these commands in Command Prompt in the project folder.

```bat
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe start.py --open
```

On macOS or Linux, create the environment with `python3 -m venv .venv` and use `.venv/bin/python` for the remaining commands. For a different port, use `python start.py --port 8001` in an activated environment. The local API explorer is at [/docs](http://127.0.0.1:8000/docs).

## Connect local tools

Open **System status** and choose **Check connections**. The app detects a running local Ollama service and lists installed models. Choose a model and select **Use this model**. Your choice is saved without restarting the app. If exactly one downloaded local model is available, it can be selected automatically. Cloud aliases are excluded from the local Ollama list.

Start Docker Desktop with Linux containers, then choose **Set up runtime checks**. This builds and selects the project test image. The page distinguishes a missing Docker command, a stopped engine, a missing or older image, and a ready environment. The first setup downloads dependencies. If you prefer the launchers, use `setup_checks_windows.bat` or `bash setup_checks.sh`.

Read [How to use SecureCodeAI](HOW_TO_USE.md) for a full walkthrough with simple examples.

## First demonstration

Choose **Run guided demo**. The app creates a separate copy of the SQLite teaching project and uses the built-in rules plus Bandit when available. It requests neither cloud AI nor online dependency checks. It prepares a repair and opens **Review fix**. Compare the colored lines and expand the individual checks. No code is changed in the saved project until you approve.

The account search is supposed to treat a name as ordinary data. The proposed edit supplies the name separately from the query. Reading the code can show that the warning disappeared. Running the same checks on both versions tells you whether actual behavior changed. The normal tests also check that existing searches still work.

Use **Check summary** to save the counts, proposal identity, test origin and results without including the source or console logs. **Download proposal** saves a copy for review. **Apply reviewed patch** saves a new project revision. Then choose **Download updated ZIP** or **Scan new revision**. The original source ZIP on your computer stays untouched.

## Your own code

1. Select **Import a ZIP**, **Paste your code** or **Generate with AI**. You can also select a project you saved previously.
2. Choose **Scan code**. This saves editor changes and opens Findings.
3. Inspect a warning to see the source location and explanation. Pick **Local fix** or **AI fix**, then **Fix & check**. The app prepares local source checks automatically. For the exact teaching example it also includes an independent set of behavior checks.
4. On **Review fix**, read the code difference and check summary. If a check is incomplete, expand **View individual checks**. Acknowledging a partial result records the decision as unverified.
5. Return to **Start page** any time to select another project or run the guided demo again.

Local source repair supports specific SQLite value interpolation, PyYAML loading, disabled TLS checks and debug mode. Some warnings require a human decision or a configured AI model. Python has the most complete support. Other supported languages have narrower pattern or syntax checks. The JavaScript review lab also has an exact-source repair and Node.js checks in Docker. Arbitrary JavaScript projects do not automatically receive this lab’s tests.

Project imports accept up to 12 MB compressed, 300 text files, 1 MB per file and 8 MB of source. The importer omits binary assets, build folders, virtual environments and common private configuration files. Downloaded ZIPs contain the imported text project. Keep the original repository for excluded assets. Check the files for secrets before using external providers.

## What the tests do

| Question | How the app answers it |
| --- | --- |
| Does the original application work? | Run the original feature tests as a baseline. They must already pass. |
| Can the extra checks catch the problem? | Run the original code with the new tests. At least one eligible behavior assertion must fail. |
| Does the change help? | Run those same tests on the proposal. Match the test IDs and check that the original tests still pass. |
| Did the edit introduce another warning? | Re-scan the candidate with the original engine configuration and compare findings and coverage. |

Docker supplies the isolated place to execute these checks. Tests describe what the code should do. Reading a file can check its structure, but cannot establish that the app behaved correctly.

**Verified** requires all validation checks, including a nonempty change, preserved source and feature tests, appropriate scanner coverage, successful runtime checks and a qualifying before-and-after result. **Partial** means evidence is missing or issues remain. **Failed** blocks approval. An assertion changing from failure to success supports only the tested behavior. It cannot guarantee that every security issue is gone.

### Docker runtime setup

Start Docker Desktop with Linux containers or Docker Engine. Choose **Set up runtime checks** in **System status**. Alternatively, run **setup_checks_windows.bat** on Windows or `bash setup_checks.sh` on macOS/Linux. Build the updated image once even if you have the older Python-only version. The equivalent command is `docker build -t securecodeai-sandbox:2-js sandbox`. After setup, choose **Check connections** in **System status**, then **Check again** on your proposal. Subsequent repairs run the checks automatically whenever Docker is available.

If Docker is offline, no submitted project is executed directly on the computer. The app can still compare source code and show a partial result. If a project needs additional packages, review and add them to `sandbox/Dockerfile` before rebuilding. Uploaded package files are never installed automatically.

### When to use Test details

Skip this page during the demo. For your own repository, include normal pytest tests in the original project. To supply extra checks, open **Test details → Advanced** before **Fix & check**, choose new Python files named `test_*.py`, read them and approve. Alternatively, select a configured model, generate tests and review its suggestions before using them. AI-written tests remain labeled separately from independent example checks.

Use top-level pytest functions that call the imported application API directly and assert a concrete result. Tests that only inspect source, rely on indirect fixtures, already pass, or encounter an application exception may leave the result partial. Review is bound to the source and test contents. Extra files cannot replace existing tests. New selections apply to the next proposal. **Check again** keeps the tests originally attached to that proposal.

## AI settings

Copy `.env.example` to `.env` in this folder. Fill in only the provider you use, then restart the server. For Ollama you can start the local service and select an installed model in **System status**. This saved choice takes precedence over OLLAMA_MODEL. An explicit model for an individual action takes precedence over the saved choice. Use `ollama list` to check which models you already have. Model weights and credentials are separate from this package.

| Provider | Key variable | Model variable |
| --- | --- | --- |
| Ollama | No key for local use | OLLAMA_MODEL |
| Gemini | GEMINI_API_KEY | GEMINI_MODEL |
| OpenAI | OPENAI_API_KEY | OPENAI_MODEL |
| Claude | ANTHROPIC_API_KEY | ANTHROPIC_MODEL |
| Hugging Face | HF_TOKEN | HF_MODEL |

- **AI security reasoning** sends project source to the selected provider. **AI triage** is a separate opt-in request that checks up to 24 high-priority warnings. Supported, uncertain and likely false alarm labels help prioritize review. Hiding a warning only affects the list. Underlying warnings remain in validation and reports.
- **AI fix** defaults to one proposal. Choose a maximum of two or three to let the model retry after an actionable validation failure. Retries use the original source and the same checks, with a short feedback summary. The app stops for success, duplicate attempts, an unavailable provider or missing evidence that another edit cannot supply. The strongest available attempt opens for review. No attempt is applied automatically.
- The proposal count limits repair calls. An enabled AI re-scan may add another request per candidate. Online dependency checks share package information with advisory services. Pricing and availability depend on your selected provider.
- The local template and predefined samples work without AI. Custom generation requires an accessible model. Test generation, AI repair and AI review can use different models. Review source and reports before sharing them.

## Research

Open **Research → Compare models** for an offline baseline or a comparison of up to four models on identical cases. The paired scores use cases completed by every method. A missing score is shown as a dash. Use the metric selector, per-case table and CSV or JSON export to check the results.

Open **Research → BaxBench** to generate and evaluate applications using the packaged tasks. Prepare the dedicated benchmark environment once, choose a scenario, framework and model, then start a run. The app saves the generated source and runs the task's functional and security checks in Docker. The optional repair step uses test feedback and reruns those checks. The task specifications and checks are included in the project. No separate project ZIP is needed.

BaxBench supports the 25 included Python scenarios with Flask and FastAPI. Three upstream scenarios requiring additional non-Python tools are outside this release. Generation uses the original task prompt with this app's system message and JSON response format. Runtime adaptations and dependency versions are documented in [the study guide](docs/STUDIES.md) and the bundled notices. Research scores apply to the selected configuration and tests.

**Single run** preserves the earlier four benchmark modes, including the option to use independently supplied tests. Only the SQLite pair of the original 12 practice cases has those extra checks. The two-case result cannot represent all twelve. For research design and command-line tools see [Research](docs/RESEARCH.md) and [Research CLI](docs/RESEARCH_CLI.md).

## Upgrading and development

Use a fresh directory. Keep your old database, credentials and virtual environment private. If you wish to reuse local SQLite history and saved model selections, stop the old server, back up its data folder and copy the backed-up data to the new project before starting. Never open the same SQLite history in both versions simultaneously. Change any old `SANDBOX_IMAGE` value to `securecodeai-sandbox:2-js` and rebuild. Recheck earlier proposals before applying. For PostgreSQL use the same environment settings as before, with the driver from `requirements-postgres.txt`. The supplied Compose file maps the database to localhost port 15432.

Bandit is included. To add optional scanners, activate your environment and install `requirements-scanners.txt` on a supported platform. For the optional Windows Semgrep Docker adapter, set `SECURECODEAI_SEMGREP_BACKEND=docker` in your local environment and prepare the separate scanner image `semgrep/semgrep:1.187.0-nonroot`. This is separate from the Python test image.

Run the offline tests in your development environment.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

To check the real Docker repair path after image setup, run `python scripts/ci_sandbox.py`. To prepare and check the BaxBench environment without calling a model, run `python scripts/baxbench_smoke.py --prepare`. To rebuild the interface, use Node 22 or newer in the frontend folder and run `npm ci` followed by `npm run build`.

The workflow in `.github/workflows/ci.yml` checks Python 3.11 and 3.12, compares the rebuilt interface to the included bundle and runs Docker integration checks for both repair validation and the packaged BaxBench control application. Successful pushes to main can produce a downloadable source ZIP in GitHub Actions. Put the contents of the securecodeai folder at the repository root, including .github. No repository has been published by this package.

For design details see [Architecture](docs/ARCHITECTURE.md), [Security](docs/SECURITY.md), [Validation](docs/VALIDATION.md) and [References](docs/SOURCES.md).
