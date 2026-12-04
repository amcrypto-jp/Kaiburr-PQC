#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
# Build and run the libFuzzer target. The provider is linked statically and
# instrumented, so that its code contributes to coverage.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BUILD_DIR=${BUILD_DIR:-"$ROOT/build/fuzz"}
SECONDS_TO_RUN=${1:-10}
mkdir -p "$BUILD_DIR/tmp"
BUILD_DIR=$(cd "$BUILD_DIR" && pwd)
export CC=clang
export TMPDIR="$BUILD_DIR/tmp"
# libFuzzer needs libstdc++, which may not be on Clang's default path.
LIBRARY_PATH="$(dirname "$(cc -print-file-name=libstdc++.so)")${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LIBRARY_PATH
SAN='-fsanitize=address,undefined -fno-omit-frame-pointer -O1'
CFLAGS_FUZZ="$SAN -fsanitize=fuzzer-no-link"

cmake_args=(
  -DCMAKE_BUILD_TYPE=Debug
  -DKAIBURR_ENABLE_FUZZERS=ON
  -DKAIBURR_BUILD_TESTS=ON
  -DBUILD_TESTING=ON
  -DKAIBURR_BUILD_EXAMPLES=OFF
  "-DCMAKE_EXE_LINKER_FLAGS=$SAN"
)
DEPS_INCLUDE="$ROOT/.deps/openssl/usr/include"
if [[ ! -f /usr/include/openssl/core.h && -f "$DEPS_INCLUDE/openssl/core.h" ]]; then
  # The bootstrap headers are accompanied by the system ABI libraries.  Use
  # the compiler's target triple instead of assuming Debian's x86-64 layout.
  machine=$(cc -dumpmachine)
  crypto=''
  ssl=''
  for libdir in "/usr/lib/$machine" "/usr/lib/$(clang -dumpmachine)" \
                /usr/lib64 /usr/lib; do
    if [[ -f "$libdir/libcrypto.so.3" && -f "$libdir/libssl.so.3" ]]; then
      crypto="$libdir/libcrypto.so.3"
      ssl="$libdir/libssl.so.3"
      break
    fi
  done
  [[ -n "$crypto" && -n "$ssl" ]] || {
    echo "Could not locate versioned OpenSSL 3 libraries for $machine" >&2
    exit 1
  }
  multiarch=$(dirname "$(dirname "$(find "$DEPS_INCLUDE" -name opensslconf.h -print -quit)")")
  [[ -f "$multiarch/openssl/opensslconf.h" ]] || {
    echo "Could not locate the OpenSSL target configuration header" >&2
    exit 1
  }
  cmake_args+=(
    -DOPENSSL_INCLUDE_DIR="$DEPS_INCLUDE"
    -DOPENSSL_CRYPTO_LIBRARY="$crypto"
    -DOPENSSL_SSL_LIBRARY="$ssl"
    "-DCMAKE_C_FLAGS=-isystem $multiarch $CFLAGS_FUZZ"
  )
else
  cmake_args+=("-DCMAKE_C_FLAGS=$CFLAGS_FUZZ")
fi
cmake -S "$ROOT" -B "$BUILD_DIR" "${cmake_args[@]}" >/dev/null
cmake --build "$BUILD_DIR" --target kaiburr_fuzz_kem \
  --parallel "${JOBS:-$(nproc)}" >/dev/null

# One seed per operation, algorithm and flag combination; see fuzz_kem.c.
mkdir -p "$BUILD_DIR/corpus"
python3 - "$BUILD_DIR/corpus" <<'PY'
import sys
from pathlib import Path

corpus = Path(sys.argv[1])
ct_lengths = (3072, 7296, 9600, 3104, 7328, 9632)
for algorithm, ct_length in enumerate(ct_lengths):
    for operation in range(4):
        for flags in range(8):
            patch = bytes((17, 0, 0, 1)) if flags & 1 else b''
            prefix = bytes(range(64)) if operation == 0 else b''
            data = bytes((operation, algorithm, flags)) + prefix + patch
            (corpus / f'seed-{operation}-{algorithm}-{flags}').write_bytes(data)
    body = bytes((i * 17 + ct_length) % 256 for i in range(ct_length))
    (corpus / f'seed-4-{algorithm}').write_bytes(
        bytes((4, algorithm, 0, 64, 0)) + body)
PY

export ASAN_OPTIONS="detect_leaks=1:abort_on_error=1${ASAN_OPTIONS:+:$ASAN_OPTIONS}"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1${UBSAN_OPTIONS:+:$UBSAN_OPTIONS}"
exec "$BUILD_DIR/kaiburr_fuzz_kem" -max_len=20000 -timeout=20 \
  -max_total_time="$SECONDS_TO_RUN" -print_final_stats=1 \
  "$BUILD_DIR/corpus"
