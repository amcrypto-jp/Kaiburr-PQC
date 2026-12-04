# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
# Sourced with "build" or "runtime" by the GNU/Linux release scripts.
release_openssl_args=()
release_openssl_libdir=''
if [[ -n ${OPENSSL_ROOT_DIR:-} ]]; then
  release_prefix=$(realpath -e -- "$OPENSSL_ROOT_DIR")
  release_openssl_cli=$release_prefix/bin/openssl
  if [[ ! -x $release_openssl_cli ]]; then
    echo "Missing OpenSSL CLI at $release_openssl_cli" >&2
    exit 1
  fi
  release_dirs=("$release_prefix/lib64" "$release_prefix/lib" "$release_prefix"/lib/*-linux-gnu)
  release_search=$(IFS=:; printf '%s' "${release_dirs[*]}")
  release_version=$(OPENSSL_CONF=/dev/null LD_LIBRARY_PATH="$release_search${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$release_openssl_cli" version)
  if [[ ! $release_version =~ ^OpenSSL\ ([34])\. ]]; then
    echo "Unsupported release toolchain: $release_version" >&2
    exit 1
  fi
  release_major=${BASH_REMATCH[1]}
  for directory in "${release_dirs[@]}"; do
    if [[ -f "$directory/libcrypto.so.$release_major" && -f "$directory/libssl.so.$release_major" ]]; then
      release_openssl_libdir=$directory
      break
    fi
  done
  if [[ -z $release_openssl_libdir ]]; then
    echo "Missing OpenSSL $release_major shared libraries under $release_prefix" >&2
    exit 1
  fi
  export LD_LIBRARY_PATH="$release_openssl_libdir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  if [[ $1 == build ]]; then
    if [[ ! -f "$release_prefix/include/openssl/core.h" ]]; then
      echo "Missing OpenSSL development headers under $release_prefix/include" >&2
      exit 1
    fi
    release_openssl_args=("-DOPENSSL_ROOT_DIR=$release_prefix" "-DOPENSSL_INCLUDE_DIR=$release_prefix/include"
      "-DOPENSSL_CRYPTO_LIBRARY=$release_openssl_libdir/libcrypto.so.$release_major"
      "-DOPENSSL_SSL_LIBRARY=$release_openssl_libdir/libssl.so.$release_major")
  fi
else
  release_openssl_cli=$(command -v openssl)
fi
