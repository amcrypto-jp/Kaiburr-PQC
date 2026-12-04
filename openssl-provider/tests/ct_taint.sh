#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
# Run the secret-taint test and its positive control under Valgrind.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 VALGRIND CT_TAINT_EXECUTABLE" >&2
  exit 2
fi
valgrind=("$1" --quiet --leak-check=no --error-exitcode=99)

status=0
"${valgrind[@]}" "$2" --control >/dev/null 2>&1 || status=$?
if [[ $status -eq 77 ]]; then
  echo "AVX2/BMI2/POPCNT unavailable; skipping"
  exit 77
fi
if [[ $status -ne 99 ]]; then
  echo "The control run did not report its deliberate leak (exit $status)." >&2
  exit 1
fi
exec "${valgrind[@]}" "$2"
