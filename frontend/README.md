# SecureCodeAI interface

This directory contains the React source and a complete production bundle.
The FastAPI server serves `dist/` directly. Node.js is **not** required to run
the application with the included bundle.

## Rebuild after editing the interface

Use Node.js 22 or newer and run the following commands.

```bash
npm ci
npm run build
```

Restart the backend if it was started before `dist/` existed. Otherwise refresh
your browser. For repeated edits, `npm run dev` watches the source and rebuilds.
the backend continues serving the assets, with browser refreshes done manually.

No external CDN, fonts, analytics, or remotely hosted JavaScript is required at
runtime. React and its license notices are included in the generated bundle.

## Main views

- **Start page** includes a guided SQLite demo. The Workbench supports importing, pasting and generating code.
- **Findings** shows source locations, confidence, tool coverage and optional AI triage. Choose **Fix & check** to prepare and check a proposal.
- **Review fix** displays the change, individual check results and any retries. Partial results require acknowledgement. Failed checks block approval.
- **Test details** explains automatic checks first. Its advanced section lets a reviewer inspect source, add Python tests and approve AI-generated tests for a future proposal.
- **Research** supports model comparisons, paired scores, CSV and JSON exports, live BaxBench generation, task execution, repair and case import and the earlier single-run modes.
- **System status** detects local Ollama models, saves the selected model and provides the one-time Docker setup action. Other providers and scanner settings are optional details.

All API calls use the same origin under `/api`. Optional application tokens are
kept in `sessionStorage` for the current browser tab and sent as Bearer headers;
provider API keys stay on the server. Download requests also support that token.

Source editing is saved before analysis. Backend revision checks prevent an older
proposal from overwriting a changed project. An unavailable tool or provider is
shown as unavailable, skipped, blocked, or failed; the interface never invents a
successful security result.
