#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BUILD_DIR=${BUILD_DIR:-"$ROOT/build"}
mkdir -p "$BUILD_DIR"
BUILD_DIR=$(cd "$BUILD_DIR" && pwd)
mkdir -p "$BUILD_DIR/tmp"
export TMPDIR="$BUILD_DIR/tmp"

cmake_args=(
  -DCMAKE_BUILD_TYPE="${BUILD_TYPE:-Release}"
  -DKAIBURR_BUILD_TESTS=ON
  -DBUILD_TESTING=ON
  -DKAIBURR_BUILD_EXAMPLES=ON
  -DKAIBURR_WARNINGS_AS_ERRORS=ON
  -DKAIBURR_GENERATE_SBOM="${KAIBURR_GENERATE_SBOM:-OFF}"
)

if [[ ! -f /usr/include/openssl/core.h ]]; then
  "$ROOT/scripts/bootstrap-openssl.sh"
  prefix="$ROOT/.deps/openssl/usr/include"
  machine=$(cc -dumpmachine)
  multiarch=$(dirname "$(dirname "$(find "$prefix" -name opensslconf.h -print -quit)")")
  crypto="/usr/lib/$machine/libcrypto.so.3"
  ssl="/usr/lib/$machine/libssl.so.3"
  if [[ ! -f "$crypto" || ! -f "$ssl" ]]; then
    echo "Could not locate versioned OpenSSL 3 libraries for $machine" >&2
    exit 1
  fi
  cmake_args+=(
    -DOPENSSL_INCLUDE_DIR="$prefix"
    -DOPENSSL_CRYPTO_LIBRARY="$crypto"
    -DOPENSSL_SSL_LIBRARY="$ssl"
    "-DCMAKE_C_FLAGS=-isystem $multiarch ${CFLAGS:-}"
  )
fi

cmake -S "$ROOT" -B "$BUILD_DIR" "${cmake_args[@]}"
cmake --build "$BUILD_DIR" --parallel "${JOBS:-$(nproc)}"
ctest --test-dir "$BUILD_DIR" --output-on-failure

cat <<EOF

Provider:  $BUILD_DIR/kaiburr.so
Benchmark: $BUILD_DIR/kaiburr_bench
Tests:     ctest --test-dir $BUILD_DIR --output-on-failure
EOF
