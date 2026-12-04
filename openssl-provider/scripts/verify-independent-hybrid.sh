#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
KYBER_COMMIT=5779f56a3cbb4736498bf7241a609b15e627423e
MODEL_COMMIT=3319bc27c1df944bcd13bace6fc0814a3e80a899
# SHA-256 of the raw kaiburr_mlkem.py file at MODEL_COMMIT.
MODEL_SHA256=5bbca2c3456e5363d440bc495da482dccf82b725c9dda3f318d7e0258cfb2014
KYBER_REPO="$ROOT/.deps/kyber-py"
MODEL_CACHE="$ROOT/.deps/independent-model/kaiburr_mlkem.py"

if [[ $# != 0 && ( $# != 3 || $1 != --compare-provider ) ]]; then
  echo "usage: $0 [--compare-provider /path/to/kaiburr_hybrid_test /path/to/kaiburr.so]" >&2
  exit 2
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
model="$work/kaiburr_mlkem.py"
if [[ -f "$MODEL_CACHE" ]]; then
  cp -- "$MODEL_CACHE" "$model"
else
  curl -fsSL "https://raw.githubusercontent.com/swechchhaad/acc/$MODEL_COMMIT/sw/acc/crypto/tests/mlkem/kaiburr_mlkem.py" \
    -o "$model"
fi
# Check the actual copy that will be imported, whether cached or downloaded.
if ! (cd "$work" && printf '%s  kaiburr_mlkem.py\n' "$MODEL_SHA256" | sha256sum -c --status); then
  echo "ACC model SHA-256 mismatch (expected $MODEL_SHA256); remove $MODEL_CACHE to retry" >&2
  exit 1
fi
if [[ ! -f "$MODEL_CACHE" ]]; then
  mkdir -p "$(dirname "$MODEL_CACHE")"
  cp -- "$model" "$MODEL_CACHE"
fi

if [[ ! -d "$KYBER_REPO/.git" ]]; then
  git clone --quiet --no-checkout https://github.com/GiacomoPope/kyber-py.git "$KYBER_REPO"
fi
# Only import pinned commit blobs from a fresh directory. A dirty checkout,
# ignored bytecode, Git checkout filters, and replace refs cannot change them.
kyber_git=(git --no-replace-objects -C "$KYBER_REPO")
"${kyber_git[@]}" fsck --strict --no-reflogs --no-dangling "$KYBER_COMMIT"
"${kyber_git[@]}" ls-tree -rz "$KYBER_COMMIT" -- src/kyber_py |
  while IFS= read -r -d '' entry; do
    path=${entry#*$'\t'}
    read -r mode kind object <<< "${entry%%$'\t'*}"
    if [[ $mode != 100644 || $kind != blob ]]; then
      echo "Unexpected Git tree entry for $path at $KYBER_COMMIT" >&2
      exit 1
    fi
    mkdir -p -- "$work/${path%/*}"
    "${kyber_git[@]}" cat-file blob "$object" > "$work/$path"
  done
if [[ ! -f "$work/src/kyber_py/__init__.py" ]]; then
  echo "Pinned kyber-py package missing from $KYBER_COMMIT" >&2
  exit 1
fi

# Isolate imports from PYTHONPATH/user site packages and leave no bytecode.
python3 -I -B "$ROOT/tests/independent_hybrid.py" "$work" "$@"
