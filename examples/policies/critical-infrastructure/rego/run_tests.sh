#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
# Runs the OPA tests for the critical infrastructure example policies.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

OPA_BIN="${OPA_BIN:-opa}"
if ! command -v "$OPA_BIN" >/dev/null 2>&1; then
  echo "error: opa executable not found on PATH" >&2
  exit 127
fi

exec "$OPA_BIN" test "$SCRIPT_DIR" -v
