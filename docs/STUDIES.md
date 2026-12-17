# Research in SecureCodeAI

Use **Research** to answer two different questions. **Compare models** measures how often a detector agrees with labels you supply. **BaxBench** generates applications and checks how often they work and satisfy the selected security tests. The two percentages mean different things.

## Start with a free local practice run

1. Open **Research** and choose **Compare models**.
2. Leave the model list empty and keep the demo dataset. Choose **Run local baseline**.
3. The built-in rules scan six examples paired with six controls. This checks that the rules behave as expected on familiar cases. It cannot establish accuracy on other applications.
4. Export JSON to inspect the case IDs and completion reasons. Export CSV to open the summary in a spreadsheet.

This exercise requires neither an AI key nor Docker. No submitted application is executed in this comparison.

## Compare two models fairly

1. Configure the models you want to test. Two different model IDs on Ollama are enough for a local comparison if the Ollama server is local.
2. Use one dataset for the whole run. After adding a model, choose **Each model on its own** to compare model findings or **Built-in rules + each model** for hybrid detection. Both include a separate built-in rules baseline.
3. Use **+ Add model** to set up two different provider and model combinations. You may include up to four. Confirm only if you are comfortable sending source to the selected endpoints, then choose **Run comparison**. Some providers charge for each request. Two models on the demo can use 24 analysis requests.
4. Check how many examples every method completed. If one model finishes eight of twelve cases, a fair comparison can use at most those eight. Look at incomplete cases and coverage before deciding which model did better.
5. Save the JSON report and your original dataset. The report records the dataset fingerprint, method, selected model IDs, case outcomes, times and labels. It leaves out case source files. Identical inputs do not guarantee identical future model replies.

The comparison uses the existing benchmark detector in the application. A prediction counts as positive when the case has at least one medium-or-higher finding with reported confidence at least 0.65. A matching case label does not prove the detector found the intended bug. Hybrid uses the union of the findings. It measures the effect of adding model findings independently of the main workbench's optional review stage.

### Reading the numbers

| Measurement | Interpretation |
|---|---|
| Coverage | Completed cases divided by all submitted cases. Failed analyses stay out of the score. |
| Paired accuracy | Correct classifications divided by the cases completed by every method. Missing when no case was shared. |
| Precision | Of the cases flagged, how many had a positive label? |
| Recall | Of the positive cases, how many were flagged? |
| F1 | A single score combining precision and recall. |
| 95% interval | A Wilson interval for one observed proportion. A broad range suggests limited information. |
| Mean milliseconds | Average elapsed time for all attempted cases, including incomplete ones. |

Read the **paired** rows in the comparison CSV for a common sample. The **all** rows use each method's completed cases separately. An empty score means its denominator was zero. The intervals describe single rates under a binomial model. Related examples, repeated tasks and hand-selected cases limit statistical interpretation. These intervals do not test the difference between two models.

### Bring a labeled dataset

Choose **Load labeled cases** and select a JSON array containing 1–100 cases. This example demonstrates the shape of one negative case.

```json
[
  {
    "id": "arithmetic-control",
    "files": {"math_utils.py": "def double(n):\n    return n * 2\n"},
    "vulnerable": false
  }
]
```

Use independent labels and include positive and negative examples. Use a unique ID for each case. The built-in baseline needs a supported source file. The comparison removes test files and passes only the source mapping to the detector. Keep labels out of file names, comments and source. Remove credentials and private information before using external AI. The web request limit is 12 MB. Each model input can have up to 100 files and 1.5 MB of source.

## Run BaxBench

Open **Research → BaxBench**. Choose **Prepare benchmark environment** once. The first build needs internet access. Select your local model and the Calculator task with Flask. Confirm the model choice and choose **Generate and test**. A normal run needs a model and Docker. The benchmark does not require a dataset ZIP.

The included subset covers 25 Python tasks with Flask and FastAPI. Each run uses the task specification, a SecureCodeAI system instruction and a structured response. See `backend/app/resources/baxbench/manifest.json` and the notices alongside it for the exact definitions. The benchmark uses separate Python 3.12 virtual environments with the versions in `image/*-requirements.txt`. This is a local adaptation of BaxBench. Its results apply only to the selected tasks, environment and prompts.

**Try to fix failures** allows the same model to propose changes using the test feedback. Original and final outcomes stay separate. These are test-informed repairs, so improvement on the repeated tests does not prove improvement on unseen tasks.

The app saves generated source and individual checks. Stop keeps the completed work. Resume continues unfinished steps with the same settings. A check can take several minutes. Download JSON, CSV or the generated source ZIP. Treat generated code as untrusted and inspect it before use.

A working application must pass the required functional checks. Success also requires complete, passing security checks. Generation failures and unfinished cases cannot earn a pass. Task-level check counts vary. They are separate from the five workbench verification categories.

Choose **Use eligible original apps in detection comparison** to evaluate detectors using working applications with conclusive security results. A clean result means no problem surfaced in the covered tests. Keep imported datasets separate from fresh runs. Use the optional import controls only to analyze compatible data you already have.

## Verification and limits

Run `python scripts/baxbench_smoke.py --prepare` with Docker to build the image and exercise a fixed Calculator control without a model. The generated application and evaluation harness share a disposable container. See SECURITY.md for limitations. The benchmark uses an internal-only service, no published ports, no host mounts and no external networking during task execution. The model provider connection runs separately on the host.
