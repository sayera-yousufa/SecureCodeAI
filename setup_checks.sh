#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
docker info >/dev/null || { echo 'Start Docker first. The application can run without Docker.' >&2; exit 1; }
docker build -t securecodeai-sandbox:2-js sandbox
echo 'The test image is ready. Wait 15 seconds, then choose Check again in Review fix.'
