#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python -m tests.test_basic
echo "Smoke finished."
