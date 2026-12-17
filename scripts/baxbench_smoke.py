#!/usr/bin/env python3
"""Opt-in Docker smoke check of the packaged BaxBench runner; makes no AI calls."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from app import baxbench, baxbench_runtime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true', help='Build the fixed benchmark image first; downloads dependencies.')
    parser.add_argument('--json', action='store_true', help='Print the actual per-check report as JSON.')
    args = parser.parse_args()
    def update(_, message):
        print(message, file=sys.stderr, flush=True)
    try:
        cap = baxbench_runtime.prepare(update) if args.prepare else baxbench_runtime.capability(refresh=True)
        if not cap['available']:
            print(cap['message'] + ' Run this script with --prepare for first-time setup.', file=sys.stderr)
            return 2
        source = (baxbench_runtime.RESOURCE_DIR / 'controls' / 'calculator_secure_fastapi.py').read_text()
        checks = baxbench.expected_checks('Calculator')
        if [kind for _, kind in checks].count('functional') != 2 or [kind for _, kind in checks].count('security') != 3:
            raise ValueError('The control check inventory changed; review this smoke test.')
        results = []
        for name, kind in checks:
            update(0, 'Running Calculator / FastAPI / ' + name)
            result = baxbench_runtime.run_check(source, 'Calculator', 'FastAPI', name, kind, cap, threading.Event())
            results.append(result)
            print(kind + ' · ' + name + ' · ' + result['status'], file=sys.stderr, flush=True)
        passed = all(row['status'] == 'passed' for row in results)
        report = {'control': 'Calculator / FastAPI', 'expected': {'functional': 2, 'security': 3},
                  'actual_passed': sum(row['status'] == 'passed' for row in results),
                  'status': 'passed' if passed else 'failed', 'environment': cap, 'checks': results}
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"Calculator smoke check: {report['actual_passed']}/5 passed. No model was called.")
        return 0 if passed else 1
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
