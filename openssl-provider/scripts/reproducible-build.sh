#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
. "$ROOT/scripts/release-openssl.sh" build
A=$(realpath -m -- "${1:-"$ROOT/build/repro-a"}")
B=$(realpath -m -- "${2:-"$ROOT/build/repro-b"}")

if ! repo_root=$(git -C "$ROOT" rev-parse --show-toplevel) ||
   ! git -C "$ROOT" ls-files --error-unmatch -- CMakeLists.txt scripts/reproducible-build.sh >/dev/null ||
   ! status=$(git -C "$repo_root" status --porcelain --untracked-files=all) || [[ -n "$status" ]]; then
  echo "Release source must be a clean, fully tracked Git tree." >&2
  echo "Commit or stash all changes before packaging." >&2
  exit 1
fi

if [[ "$A/" == "$B/"* || "$B/" == "$A/"* ]]; then
  echo "Reproducibility requires separate, non-overlapping build directories." >&2
  exit 1
fi
for build in "$A" "$B"; do
  # In-tree builds must not enter the source-tree hash or overwrite source files.
  if [[ "$build" == / || "$repo_root/" == "$build/"* ||
        ( "$build" == "$repo_root/"* && "$build" != "$ROOT/build/"* ) ]]; then
    echo "Use build directories below $ROOT/build or outside the repository: $build" >&2
    exit 1
  fi
  if [[ -e "$build" ]] &&
     ! grep -Fxq "CMAKE_HOME_DIRECTORY:INTERNAL=$ROOT" "$build/CMakeCache.txt" 2>/dev/null &&
     [[ ! -d "$build" || -n $(ls -A -- "$build") ]]; then
    echo "Refusing to remove a non-build path: $build" >&2
    exit 1
  fi
done

# Force Release even with BUILD_TYPE or CMAKE_GENERATOR set in the environment.
# Disable CMake RPATH rewriting at install time (the SBOM hashes the built ELF).
args=(
  "${release_openssl_args[@]}"
  -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local
  -DBUILD_TESTING=ON -DKAIBURR_BUILD_TESTS=ON -DKAIBURR_WARNINGS_AS_ERRORS=ON
  -DKAIBURR_ENABLE_HARDENING=ON -DKAIBURR_ENABLE_REPRODUCIBLE=ON
  -DKAIBURR_GENERATE_SBOM=ON -DCMAKE_SKIP_RPATH=ON
)
for dir in CMAKE_INSTALL_LIBDIR CMAKE_INSTALL_DOCDIR; do
  value=${!dir-}
  [[ -n "$value" ]] || continue
  if [[ ! "$value" =~ ^[a-zA-Z0-9_.+-]+(/[a-zA-Z0-9_.+-]+)*$ ||
        "/$value/" == */./* || "/$value/" == */../* ]]; then
    echo "$dir must be a relative install path without . or .. segments: $value" >&2
    exit 1
  fi
  args+=("-D$dir:PATH=$value")
done

# Use pre-extracted local headers if system headers are absent, as in build-local.sh,
# but never bootstrap or download dependencies in a release recipe.
local_headers="$ROOT/.deps/openssl/usr/include"
if [[ -z ${OPENSSL_ROOT_DIR:-} && ! -f /usr/include/openssl/core.h && -f "$local_headers/openssl/core.h" ]]; then
  machine=$(cc -dumpmachine)
  crypto="/usr/lib/$machine/libcrypto.so.3"
  ssl="/usr/lib/$machine/libssl.so.3"
  if [[ ! -f "$local_headers/$machine/openssl/opensslconf.h" || ! -f "$crypto" || ! -f "$ssl" ]]; then
    echo "Could not find the pre-extracted OpenSSL configuration and system libraries for $machine" >&2
    exit 1
  fi
  args+=(
    "-DOPENSSL_INCLUDE_DIR=$local_headers" "-DOPENSSL_CRYPTO_LIBRARY=$crypto"
    "-DOPENSSL_SSL_LIBRARY=$ssl" "-DCMAKE_C_FLAGS=-isystem \"$local_headers/$machine\" ${CFLAGS:-}"
  )
fi

jobs=${JOBS:-$(nproc)}
rm -rf -- "$A" "$B"
for build in "$A" "$B"; do
  cmake -S "$ROOT" -B "$build" "${args[@]}"
  cmake --build "$build" --parallel "$jobs"
  ctest --test-dir "$build" --output-on-failure
done
cmp -- "$A/kaiburr.so" "$B/kaiburr.so"
cmp -- "$A/sbom.json" "$B/sbom.json"
printf 'Two clean Release build directories on this host produced identical provider and SBOM bytes.\n'
printf 'Built provider SHA-256: '
sha256sum < "$A/kaiburr.so" | awk '{print $1}'
