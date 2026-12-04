#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
# Build and test the provider against one OpenSSL in every configuration listed
# in docs/VALIDATION.md, on x86-64 Linux. The OpenSSL is an install prefix
# (include/ and lib64/ or lib/) or an in-tree build directory. Each build links
# its shared libraries and carries a run path to them, and a configuration
# passes only if the test programs resolve libcrypto from that tree, so the
# system OpenSSL cannot stand in for it. Nothing is installed. The exit status
# is 0 only if every selected configuration built without failed tests and
# registered the tests that depend on Valgrind, readelf and GCC.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)

usage() {
  local code=2 line
  if [[ ${1:-} =~ ^[0-9]+$ ]]; then
    code=$1
    shift
  fi
  for line in "$@"; do
    echo "$line" >&2
  done
  cat >&2 <<EOF
usage: $0 [OPTIONS] OPENSSL_TREE [CONFIG ...]

Build and test the provider against OPENSSL_TREE, an installed OpenSSL (include/
and lib64/ or lib/) or an in-tree build directory, in the configurations of
docs/VALIDATION.md. CC and CLANG select the compilers (default: cc and
clang). Each configuration gets a directory below the build directory holding
configure.log, build.log and ctest.log.

Options:
  -C, --build-dir DIR  build directory (default: build/openssl-<version>)
  -j, --jobs N         parallel build jobs (default: $(nproc))
  -n, --list           list the configurations and exit
  -h, --help           show this help

CONFIG is "all" (default) or any of the names printed by --list.
EOF
  exit "$code"
}

ASAN='-fsanitize=address,undefined -fno-omit-frame-pointer -O1'
TSAN='-fsanitize=thread -fno-omit-frame-pointer'
ASAN_ENV='ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1'
# name|compiler|build type|AVX2|C flags|linker flags|extra CMake arguments|ctest environment|description
SPECS=(
  "release|gcc|Release|ON|||||default"
  "scalar|gcc|Release|OFF|||||scalar arithmetic only"
  "debug|gcc|Debug|ON|||||unoptimized"
  "coverage|gcc|Coverage|ON|||-DCMAKE_C_FLAGS_COVERAGE=-O0||custom unoptimized configuration"
  "minsizerel|gcc|MinSizeRel|ON|||||size-optimized"
  "lto|gcc|Release|ON|-O3 -flto||||link-time optimization"
  "no-hardening|gcc|Release|ON|||-DKAIBURR_ENABLE_HARDENING=OFF||without hardening options"
  "asan|gcc|Debug|ON|$ASAN|$ASAN||$ASAN_ENV|ASan, LSan and UBSan"
  "tsan|gcc|RelWithDebInfo|ON|$TSAN|$TSAN||TSAN_OPTIONS=halt_on_error=1|TSan"
  "clang|clang|Release|ON|||||default"
  "clang-asan|clang|Debug|ON|$ASAN -shared-libsan|$ASAN -shared-libsan||$ASAN_ENV|ASan, LSan and UBSan"
)

build_root=''
jobs=$(nproc)
list=0
while (( $# )); do
  case $1 in
    -C|--build-dir) [[ $# -ge 2 ]] || usage "$1 needs a directory"; build_root=$2; shift 2 ;;
    -j|--jobs) [[ $# -ge 2 ]] || usage "$1 needs a number"; jobs=$2; shift 2 ;;
    -n|--list) list=1; shift ;;
    -h|--help) usage 0 ;;
    --) shift; break ;;
    -*) usage "unknown option: $1" ;;
    *) break ;;
  esac
done
[[ $jobs =~ ^[1-9][0-9]*$ ]] || usage "--jobs needs a positive number"

if (( list )); then
  printf '%-13s %-8s %-13s %-4s %s\n' Configuration Compiler 'Build type' AVX2 Description
  for spec in "${SPECS[@]}"; do
    IFS='|' read -r name compiler type avx2 _ _ _ _ description <<< "$spec"
    printf '%-13s %-8s %-13s %-4s %s\n' "$name" "$compiler" "$type" "$avx2" "$description"
  done
  exit 0
fi

[[ $# -ge 1 ]] || usage
[[ -d $1 ]] || { echo "OpenSSL tree not found: $1" >&2; exit 1; }
prefix=$(realpath -e -- "$1")
shift
selected=("$@")
if [[ ${#selected[@]} -eq 1 && ${selected[0]} == all ]]; then
  selected=()
fi
for config in ${selected[@]+"${selected[@]}"}; do
  known=0
  for spec in "${SPECS[@]}"; do
    [[ ${spec%%|*} != "$config" ]] || known=1
  done
  (( known )) || usage "unknown configuration: $config"
done

[[ $(uname -m) == x86_64 ]] || {
  echo "The configurations of docs/VALIDATION.md are x86-64 only." >&2
  exit 1
}
for tool in cmake ldd; do
  command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required." >&2; exit 1; }
done
if ! command -v valgrind >/dev/null 2>&1; then
  echo "warning: Valgrind is not installed, so ct-taint-ref and ct-taint-avx2 cannot be" >&2
  echo "         configured and the configurations that need them will be incomplete." >&2
fi

header=$prefix/include/openssl/opensslv.h
if [[ ! -f $header ]]; then
  echo "No OpenSSL headers at $header" >&2
  exit 1
fi
if [[ ! -f $prefix/include/openssl/macros.h ]]; then
  # Generated headers alone identify an out-of-tree build; the rest of the
  # headers stay in its source directory.
  echo "$prefix holds only generated headers, so it is an out-of-tree OpenSSL build." >&2
  echo "Use its install prefix (make install_sw) or an in-tree build directory." >&2
  exit 1
fi
version=$(sed -n 's/^#[[:space:]]*define[[:space:]]*OPENSSL_VERSION_STR[[:space:]]*"\([^"]*\)".*/\1/p' \
  "$header")
[[ -n $version ]] || { echo "No OPENSSL_VERSION_STR in $header" >&2; exit 1; }
libdir=''
for candidate in lib64 lib lib/x86_64-linux-gnu .; do
  if [[ -f $prefix/$candidate/libcrypto.so && -f $prefix/$candidate/libssl.so ]]; then
    libdir=$candidate
    break
  fi
done
[[ -n $libdir ]] || {
  echo "No libcrypto.so and libssl.so below $prefix (looked in lib64, lib and the top directory)." >&2
  exit 1
}
lib="$prefix/${libdir#.}"

gcc_cc=${CC:-cc}
clang_cc=${CLANG:-clang}
# Clang's default sanitizer runtime may be static. The module is linked with
# --no-undefined and therefore needs -shared-libsan, which leaves the shared
# runtime off the loader path, so the test run gets its directory first.
clang_rt_dir=''
if resource=$("$clang_cc" -print-resource-dir 2>/dev/null); then
  runtime=$(find "$resource" -name 'libclang_rt.asan*.so' -print -quit 2>/dev/null)
  if [[ -n $runtime ]]; then
    clang_rt_dir=$(dirname "$runtime")
  fi
fi

build_root=$(realpath -m -- "${build_root:-$ROOT/build/openssl-$version}")
common=(
  -DKAIBURR_BUILD_TESTS=ON -DBUILD_TESTING=ON -DKAIBURR_BUILD_EXAMPLES=ON
  -DKAIBURR_WARNINGS_AS_ERRORS=ON -DKAIBURR_GENERATE_SBOM=OFF
  "-DOPENSSL_INCLUDE_DIR=$prefix/include"
  "-DOPENSSL_CRYPTO_LIBRARY=$lib/libcrypto.so"
  "-DOPENSSL_SSL_LIBRARY=$lib/libssl.so"
)

echo "OpenSSL $version at $prefix (libraries in $lib)"
for compiler in "$gcc_cc" "$clang_cc"; do
  printf '%s: %s (%s)\n' 'Compiler' "$compiler" \
    "$("$compiler" -dumpfullversion 2>/dev/null ||
      "$compiler" -dumpversion 2>/dev/null || echo 'not found')"
done
echo "Build directory: $build_root"
if [[ ${#selected[@]} -eq 0 ]]; then
  echo "Configurations: all ${#SPECS[@]}"
else
  echo "Configurations: ${selected[*]}"
fi

rows=()
add_row() {
  rows+=("$1|$2|$3|$4|$5|$6|$7|$8")
}
# Show the end of a failed step's log, so that a log is not needed to see why.
show_log() {
  echo "    --- last $1 lines of ${2#$build_root/} ---"
  tail -n "$1" -- "$2" | sed 's/^/    /'
}

run_config() {
  local name=$1 compiler=$2 type=$3 avx2=$4 cflags=$5 ldflags=$6 extra=$7 test_env=$8
  local sanitized=0 cc_bin=$gcc_cc start=$SECONDS
  local B=$build_root/$name rc=0 warnings=0 linked='' total=0 pass=0 skip=0 fail=0
  local registered='' status='' note=''
  local missing=() required=() run_env=() args=()
  case $name in asan|tsan|clang-asan) sanitized=1 ;; esac
  if [[ $compiler == clang ]]; then
    cc_bin=$clang_cc
  fi
  if [[ -n $test_env && ! $test_env =~ ^[A-Z_]+=[^[:space:]]+([[:space:]]+[A-Z_]+=[^[:space:]]+)*$ ]]; then
    echo "internal error: bad ctest environment for $name: $test_env" >&2
    exit 1
  fi

  echo "==> $name ($cc_bin, $type, AVX2 $avx2)"
  if ! command -v "$cc_bin" >/dev/null 2>&1; then
    add_row "$name" "$cc_bin" "$type" 0 0 0 SKIPPED 'compiler not found'
    return 1
  fi
  args=(-S "$ROOT" -B "$B" "-DCMAKE_C_COMPILER=$cc_bin" "-DCMAKE_BUILD_TYPE=$type"
    "-DKAIBURR_ENABLE_AVX2=$avx2" "${common[@]}" "-DCMAKE_C_FLAGS=$cflags")
  if [[ -n $ldflags ]]; then
    args+=("-DCMAKE_EXE_LINKER_FLAGS=$ldflags" "-DCMAKE_MODULE_LINKER_FLAGS=$ldflags")
  fi
  if [[ -n $extra ]]; then
    args+=("$extra")
  fi
  if [[ -n $test_env ]]; then
    read -r -a run_env <<< "$test_env"
  fi
  if [[ $name == clang-asan && -n $clang_rt_dir ]]; then
    run_env+=("LD_LIBRARY_PATH=$clang_rt_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}")
  fi

  mkdir -p -- "$B"
  if ! cmake "${args[@]}" > "$B/configure.log" 2>&1; then
    add_row "$name" "$cc_bin" "$type" 0 0 0 FAILED "configure failed, see $B/configure.log"
    show_log 25 "$B/configure.log"
    return 1
  fi
  if ! cmake --build "$B" --parallel "$jobs" > "$B/build.log" 2>&1; then
    add_row "$name" "$cc_bin" "$type" 0 0 0 FAILED "build failed, see $B/build.log"
    grep -n -E 'error:|undefined reference|Error [0-9]+$' "$B/build.log" | head -n 15 || true
    show_log 25 "$B/build.log"
    return 1
  fi
  warnings=$(grep -c 'warning:' "$B/build.log" || true)

  # The tests must load this tree's libcrypto, not one from the system.
  deps=$(env ${run_env[@]+"${run_env[@]}"} ldd "$B/kaiburr_tls_test" 2>&1 || true)
  linked=$(awk '$1 ~ /^libcrypto\.so/ { print $3; exit }' <<< "$deps")
  if [[ $linked != "$prefix/"* || ! -f $linked ]]; then
    detail=$(grep -m 1 -- 'libcrypto' <<< "$deps" || head -n 1 <<< "$deps")
    add_row "$name" "$cc_bin" "$type" 0 0 0 FAILED \
      "test programs would load libcrypto from ${linked:-an unknown path} instead of $prefix ($detail)"
    return 1
  fi

  env ${run_env[@]+"${run_env[@]}"} ctest --test-dir "$B" --output-on-failure \
    --timeout 1800 > "$B/ctest.log" 2>&1 || rc=$?
  total=$(grep -c -E '^ *[0-9]+/[0-9]+ Test +#[0-9]+:' "$B/ctest.log" || true)
  pass=$(grep -c -E '^ *[0-9]+/[0-9]+ Test +#[0-9]+: .*[[:space:]]Passed[[:space:]]' \
    "$B/ctest.log" || true)
  skip=$(grep -c -E '^ *[0-9]+/[0-9]+ Test +#[0-9]+: .*\*\*\*Skipped' "$B/ctest.log" || true)
  fail=$(( total - pass - skip ))

  # Tests that depend on optional tools must have been configured, as in CI.
  if (( ! sanitized )); then
    required+=(ct-taint-ref)
    if [[ $avx2 == ON ]]; then
      required+=(ct-taint-avx2)
    fi
  fi
  if [[ $avx2 == ON ]]; then
    required+=(avx2-cet-notes)
  fi
  if [[ $compiler == gcc && $cflags != *-flto* ]] && (( ! sanitized )); then
    required+=(stack-usage)
  fi
  registered=$(ctest --test-dir "$B" -N 2>/dev/null |
    sed -n 's/^ *Test *#[0-9]*: //p' || true)
  for test in "${required[@]}"; do
    if ! grep -Fxq -- "$test" <<< "$registered"; then
      missing+=("$test")
    fi
  done

  if (( total == 0 )); then
    status=FAILED
    note="no test results, see $B/ctest.log"
    show_log 40 "$B/ctest.log"
  elif (( rc != 0 || fail > 0 )); then
    status=FAILED
    note="ctest exit status $rc with $fail of $total tests failed, see $B/ctest.log"
    # The failed tests carry their output; rerun only them.
    echo "    --- failed tests, rerun for their output ---"
    env ${run_env[@]+"${run_env[@]}"} ctest --test-dir "$B" --rerun-failed \
      --output-on-failure --timeout 1800 2>&1 | tail -n 120 || true
  elif (( ${#missing[@]} )); then
    status=INCOMPLETE
    note="not configured: ${missing[*]} (missing Valgrind, readelf or GCC?)"
  else
    status=OK
    if (( skip > 0 )); then
      note="$skip skipped by design"
    fi
  fi
  if (( warnings > 0 )); then
    note="${note:+$note, }$warnings compiler warnings"
  fi
  add_row "$name" "$cc_bin" "$type" "$pass" "$fail" "$skip" "$status" "$note"
  echo "    libcrypto: $linked"
  echo "    ctest: $pass passed, $fail failed, $skip skipped [$(( SECONDS - start )) s] $status"
  [[ $status == OK ]]
}

overall=0
for spec in "${SPECS[@]}"; do
  IFS='|' read -r name compiler type avx2 cflags ldflags extra test_env _ <<< "$spec"
  if [[ ${#selected[@]} -gt 0 ]]; then
    wanted=0
    for config in "${selected[@]}"; do
      [[ $config != "$name" ]] || wanted=1
    done
    (( wanted )) || continue
  fi
  run_config "$name" "$compiler" "$type" "$avx2" "$cflags" "$ldflags" "$extra" \
    "$test_env" || overall=1
done

echo
printf '%-13s %-22s %-13s %6s %6s %7s  %s\n' \
  Configuration Compiler 'Build type' Passed Failed Skipped Status
for row in "${rows[@]}"; do
  IFS='|' read -r name cc type pass fail skip status note <<< "$row"
  if [[ -n $note ]]; then
    text="$status: $note"
  else
    text=$status
  fi
  printf '%-13s %-22s %-13s %6d %6d %7d  %s\n' "$name" "$(basename "$cc")" "$type" \
    "$pass" "$fail" "$skip" "$text"
done
echo "Logs: $build_root/<configuration>/{configure,build,ctest}.log"
exit "$overall"
