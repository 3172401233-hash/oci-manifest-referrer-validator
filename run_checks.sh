#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON:-python3}"

echo "== compileall =="
"$PYTHON_BIN" -m compileall -q oci_manifest_referrer_validator tests

echo "== unittest =="
"$PYTHON_BIN" -m unittest discover -s tests -v

echo "== deterministic acceptance =="
"$PYTHON_BIN" -m oci_manifest_referrer_validator acceptance \
  --seed 20261212 \
  --json artifacts/acceptance-report.json

echo "ALL_CHECKS_PASSED"
