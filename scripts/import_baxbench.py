#!/usr/bin/env python3
"""Convert previously graded BaxBench application files into labeled study JSON.

Only reads paired ground_truth.json and app.py bytes from a companion benchmark/
directory or ZIP. No application imports, extraction, execution or network calls.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.baxbench_data import convert, MAX_OUTPUT_BYTES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="ZIP with benchmark/ or a local benchmark directory")
    parser.add_argument("--out", type=Path, default=Path("baxbench_cases.json"))
    parser.add_argument("--model", help="Optional exact generator name to select a cohort")
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()
    try:
        cases, skipped = convert(args.source, args.limit, args.model)
        output = json.dumps(cases, indent=2, ensure_ascii=False).encode()
        if len(output) > MAX_OUTPUT_BYTES:
            raise ValueError("Output exceeds 10 MB. Use a smaller --limit.")
        with args.out.open("xb") as f:
            f.write(output)
        print(f"Wrote {len(cases)} labeled cases to {args.out}.")
        print("Excluded records", json.dumps(skipped, sort_keys=True))
        print("This JSON includes source text. Review it before selecting AI models.")
    except (OSError, ValueError, zipfile.BadZipFile, NotImplementedError, RecursionError) as exc:
        print(f"Import failed. {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
