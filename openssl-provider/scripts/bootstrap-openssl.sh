#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DEPS="$ROOT/.deps"
PREFIX="$DEPS/openssl"

if [[ -f "$PREFIX/usr/include/openssl/core.h" ]]; then
  echo "Local OpenSSL headers already present in $PREFIX"
  exit 0
fi
if [[ -f /usr/include/openssl/core.h ]]; then
  echo "System OpenSSL development headers are already installed"
  exit 0
fi
for tool in apt-get dpkg-deb; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Install OpenSSL 3.5 or newer development headers (libssl-dev) and CMake." >&2
    exit 1
  fi
done

mkdir -p "$DEPS/download" "$PREFIX"
(
  cd "$DEPS/download"
  apt-get download libssl-dev
)
dpkg-deb -x "$DEPS/download"/libssl-dev_*.deb "$PREFIX"
rm -f "$DEPS/download"/libssl-dev_*.deb
echo "Extracted OpenSSL development headers to $PREFIX (no root changes made)"
