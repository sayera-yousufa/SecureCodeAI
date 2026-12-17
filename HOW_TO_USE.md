# Using SecureCodeAI

Start with the guided demo. It uses a small account-search example and shows the complete repair process. After you understand that example, try your own project or run a research experiment.

## First launch on Windows

Stop a previous version with Ctrl+C in its command window. Extract the project into a fresh folder and double-click **start_windows.bat**. Python 3.12 is recommended. The first launch installs the application dependencies, so it needs an internet connection. Keep the command window open while using the website.

Open [SecureCodeAI](http://127.0.0.1:8000/) if your browser does not open automatically.

## Connect Ollama and Docker

Open **System status** and choose **Check connections**.

For Ollama, open the Ollama application and choose an installed model from **Installed Ollama model**. Choose **Use this model**. The app saves this choice for later launches. If no models appear, run `ollama list` in a terminal. An empty list means a model still needs to be downloaded using Ollama. Check connections again after the download finishes.

For Docker, start Docker Desktop and wait for its engine to be ready. Use Linux containers. Choose **Set up runtime checks** in System status. This prepares the updated Python and Node.js test image and downloads its dependencies once. Opening Docker Desktop alone does not create that image. Keep Docker running while checking repairs.

The BaxBench research feature has a separate environment containing its web-app dependencies and benchmark checks. Its setup button is inside **Research → BaxBench**. You only need this second environment when running those experiments.

## JavaScript review lab

1. In **System status**, prepare the new test image once. Its name ends in `2-js`. Existing Docker and Ollama installations can stay.
2. In **Workbench**, choose **Try a sample project → JavaScript review lab**. Open a fresh copy so it contains the feature tests. Keep the default scan options.
3. Choose **Scan code**. The three built-in warnings concern shell arguments, text rendering and unrestricted calculation.
4. In **Findings**, use **Local fix · no AI → Fix & check**. This proposes one change to app.js for all three issues. The lab expects plain text, validated hostnames and arithmetic with two decimal numbers and one operator.
5. In **Review fix**, check for 3 → 0 findings. With the updated image and compatible settings, three feature tests should pass on both copies. Four security checks should fail on the original and pass on the proposal. A simulated document and a process-call recorder let the tests check rendering and arguments without a browser or a real network ping.
6. Review the change and choose **Apply reviewed patch**. Download the updated ZIP.
7. To compare AI, load another fresh sample. Choose **AI fix**, select Ollama and an installed model, then choose **Fix & check**. The model may need a second attempt. If a proposal fails, try the local fix on the unchanged original. No model is guaranteed to solve every problem.

The local JavaScript repair is limited to this exact example. Custom code can be scanned and reviewed with AI. The app does not install or run arbitrary npm projects. The test files use Python to launch Node.js in the Docker image.

## Try the guided demo

1. Open **Start page** and choose **Run guided demo**.
2. Wait while the app creates the example, scans it, prepares a local correction and performs the available checks.
3. Read the proposed change on **Review fix**. Red lines are removed and green lines are added.
4. Read the five verification results. Open individual details if a check is incomplete or fails.
5. Choose **Apply reviewed patch** when you want to keep the edit. A partial result requires acknowledgement. A failed result cannot be applied.
6. Choose **Download updated ZIP** to save the corrected project. **Scan new revision** checks the saved code again.

The demo does not require an AI model. Without Docker, it can show the source change, while runtime verification stays incomplete. Once Docker is ready, choose **Check again** on the existing proposal.

## Scan and repair your own project

Choose **Import a ZIP** for an existing project. Choose **Paste your code** for a small example, give it a name and paste the code into the editor. Include your normal test files if you have them.

Choose **Scan code** to save the source and inspect it. In **Findings**, open a warning to see its location and explanation. If you enabled AI security reasoning, the selected provider also reviews the source. Optional AI triage helps prioritize which warnings need attention.

Choose a repair method. **Local fix** handles the supported patterns without an AI request. **AI fix** asks your selected model to propose a change. For AI repair, you may choose up to three proposals so the model can try again after actionable validation feedback.

Choose **Fix & check**. Read the code difference and the five results on **Review fix**, then decide whether to apply. The app checks the proposal before applying it. Your source can still require manual edits when a problem is outside the supported repairs.

## Generate a project with AI

1. Connect a model in System status.
2. Choose **Generate with AI**.
3. Describe the application, choose its language and confirm the provider/model.
4. Generate the code and inspect the returned files.
5. Choose **Scan code**, then follow the same repair and review process.

Generated code can contain mistakes. The normal checks apply to it too. Small Python projects currently have the most complete runtime support.

## Understand the five checks

| Check | What it establishes |
| --- | --- |
| Valid code change | The proposed change exists and the available syntax checks pass. |
| Functions and checks preserved | The supported source checks did not find removed features, modified original tests or attempts to weaken evaluation. |
| Security scan rechecked | The source was scanned again and the findings and tool coverage were compared. |
| Problem fixed in a running test | The same eligible behavior check demonstrated the problem before the change and passed afterward. |
| Existing features still work | The original feature tests ran and passed again on the proposed version. |

These checks cover the behavior and patterns that were actually examined. Passing them does not establish that every possible input or deployment configuration is safe.

**Verified** means the required evidence was present and the checks passed. **Partial** means evidence is missing or a check is incomplete. **Failed** means a check found a problem and the proposal is blocked from approval.

## What Test details means

A test is a short program that calls a feature and checks the result. For example, the account-search test asks for Alice and expects Alice's record. A security behavior test checks whether unusual input changes the result in a way the application should prevent.

For the included demo, you can go directly to **Fix & check**. The checks are already available. The main part of **Test details** explains what they do and shows the proposal's results.

Open **Advanced · Inspect, generate or add test files** when you want to inspect the test source or add checks for your own application. You can generate a suggestion with AI, read it and approve it, or supply a new Python test file yourself. The original project tests are preserved. An approved selection is used for the next proposal. **Check again** reuses the tests already attached to its proposal.

For a custom project, source rules alone cannot confirm runtime behavior. If no appropriate behavior tests are available, that part of verification stays partial. Adding tests that call your application's actual functions can supply the missing evidence.

## Why Docker is used

Scanning reads the source code. Runtime testing actually runs that code. Docker provides a separate temporary environment for the execution, with the required Python packages and resource limits. The app runs the original and proposed versions in separate containers and compares their results.

Ollama and Docker have different jobs. Ollama runs the selected language model and produces suggestions. Docker runs the application checks. Running Ollama does not make Docker ready, and running Docker does not choose a model in Ollama.

## Research experiments

For a quick first experiment, open **Research → Compare models** and run the local baseline on the included practice cases. Add models when you want to compare detectors on the same source examples. Check how many cases every model completed before comparing their scores.

For a new application experiment, open **Research → BaxBench** and choose **Prepare benchmark environment**. Select Ollama, an installed coding model, **Calculator** and **Flask**. Tick **Use my selected models for this run**, then choose **Generate and test**. For a repair experiment, first turn on **Try to fix failures**, then choose **Generate, test and try repairs**. The application generates code and evaluates it with the packaged task checks. You can enable repair to ask the model for a correction using the test feedback and rerun the same checks. Results are saved as the run progresses. Start with one task and one model so you can inspect the generated application and individual outcomes before increasing the experiment size.

BaxBench supplies task specifications and evaluation checks. You do not need another project's ZIP to run the bundled tasks. Model weights remain in Ollama or at the selected provider. Docker images are prepared on your computer during setup.

Choose **Use eligible original apps in detection comparison** to transfer completed, working examples into Compare models. Use the result tables and JSON/CSV exports to inspect the outcomes. A failed generation or incomplete test stays visible. Local practice detection scores and BaxBench application pass rates measure different things and should be described separately in a presentation.

## If something is incomplete

| Message or situation | Next action |
| --- | --- |
| Ollama is unreachable | Open Ollama and check connections again. If the backend is in a VM or container, its local address may differ from the laptop's address. |
| No installed models | Download a model through Ollama, then check connections and select it. |
| Docker is not ready | Wait for Docker Desktop's Linux engine to start, then check connections. |
| Test image missing | Use Set up runtime checks. BaxBench has its own setup on the research page. |
| An image build failed | Check the reported reason, Docker's status and the internet connection. Retry after correcting the cause. |
| A custom project's tests cannot import a package | Review the missing package and add it to the appropriate test image before rebuilding. Submitted dependency files are not installed automatically. |
| Partial after Docker setup | Read the five results. The project may need suitable behavior tests or a scanner may still be unavailable. |
| AI request failed or returned invalid code | Read the error and check the selected model. A model being installed does not guarantee it can complete every task correctly. |

The development checks and environment limits for this release are documented in `docs/VALIDATION.md`.
