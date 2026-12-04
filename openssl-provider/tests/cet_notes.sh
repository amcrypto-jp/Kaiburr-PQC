#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
# Every object must be marked as IBT and SHSTK compatible. The linker drops the
# property from the whole module if a single input object lacks it.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 READELF OBJECT..." >&2
  exit 2
fi
readelf=$1
shift
for object in "$@"; do
  notes=$(LC_ALL=C "$readelf" -n "$object")
  if [[ "$notes" != *'x86 feature: IBT, SHSTK'* ]]; then
    echo "No IBT/SHSTK property in $object" >&2
    exit 1
  fi
done
echo "$# objects are marked as CET compatible."
