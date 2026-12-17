#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv
fi
if [[ ! -f .venv/securecodeai-v2.ready ]]; then
  .venv/bin/python -m pip install -r requirements.txt
  touch .venv/securecodeai-v2.ready
fi
exec .venv/bin/python start.py --open "$@"
