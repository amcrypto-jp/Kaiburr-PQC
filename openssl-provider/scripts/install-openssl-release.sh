#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
# Download an OpenSSL release tarball from the project's GitHub releases,
# check it against the SHA-256 pinned here and against the project's release
# key in scripts/keys/openssl-release.asc, build it unmodified with default
# options, and install it into a private prefix. Nothing is installed outside
# that prefix. scripts/test-openssl-prefix.sh then tests this provider against
# it.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)

# The key is "OpenSSL <openssl@openssl.org>" as published at
# https://openssl-library.org/source/pubkeys.asc. Its signing subkey
# C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2 signed the releases listed below.
KEY=$ROOT/scripts/keys/openssl-release.asc
KEY_FINGERPRINT=B146647E45A7B33947AB226B2A2C87D161692D40
# release|SHA-256 of openssl-<release>.tar.gz, recorded from a copy whose
# signature was verified with that key. Add a line for each new release.
RELEASES=(
  "4.0.3|325b5c806167c13b40b1ffeadfe0248197c00eccc4cf123ec1e28d2d2fd216d9"
  "4.1.0|50c17baf54cb008f6ce42d50deb4b28050a1aad711636cabd4b241c7e90cc2fd"
)

releases() {
  local entry
  for entry in "${RELEASES[@]}"; do
    printf '%s ' "${entry%%|*}"
  done
}

usage() {
  local line
  for line in "$@"; do
    echo "$line" >&2
  done
  cat >&2 <<EOF
usage: $0 RELEASE [PREFIX [WORKDIR]]

Download, verify, build and install OpenSSL RELEASE. PREFIX receives the
install tree (default: .deps/openssl-RELEASE/prefix). Verified downloads and
failed build diagnostics stay in WORKDIR (default: .deps/openssl-RELEASE).

Releases with a pinned SHA-256: $(releases)
EOF
  exit 2
}

[[ $# -ge 1 && $# -le 3 ]] || usage
release=$1
[[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || usage "not a release version: $release"
sha256=''
for entry in "${RELEASES[@]}"; do
  if [[ ${entry%%|*} == "$release" ]]; then
    sha256=${entry#*|}
  fi
done
[[ -n $sha256 ]] || usage "no pinned SHA-256 for OpenSSL $release"
work=$(realpath -m -- "${3:-$ROOT/.deps/openssl-$release}")
prefix=$(realpath -m -- "${2:-$work/prefix}")

for tool in curl gpg perl make cc flock; do
  command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required." >&2; exit 1; }
done

name=openssl-$release
base=https://github.com/openssl/openssl/releases/download/$name
mkdir -p -- "$work/download" "$prefix"
run=$(mktemp -d "$work/build-$release.XXXXXXXX")
mkdir -- "$run/src" "$run/build" "$run/gnupg"
chmod 700 "$run/gnupg"
export GNUPGHOME="$run/gnupg"
cleanup() {
  local status=$?
  gpgconf --kill all >/dev/null 2>&1 || true
  if (( status == 0 )); then
    rm -rf -- "$run"
  else
    echo "OpenSSL build diagnostics: $run" >&2
  fi
}
trap cleanup EXIT

# Use a private snapshot for verification and extraction. Only downloads are
# cached. In particular, a previous Configure or configdata.pm is never used.
tarball=$run/$name.tar.gz
cached=$work/download/$name.tar.gz
if [[ -s $cached ]]; then
  cp -- "$cached" "$tarball"
else
  curl -fsSLo "$tarball" "$base/$name.tar.gz"
fi
for suffix in .sha256 .asc; do
  curl -fsSLo "$tarball$suffix" "$base/$name.tar.gz$suffix"
done

# The tarball must match the pinned SHA-256 and the published checksum.
if ! printf '%s  %s\n' "$sha256" "$tarball" | sha256sum -c --status; then
  echo "SHA-256 mismatch for $tarball: expected $sha256, got $(sha256sum < "$tarball" | cut -d ' ' -f1)." >&2
  if [[ -s $cached ]]; then
    echo "Remove the cached archive to download a fresh copy: $cached" >&2
  fi
  exit 1
fi
published=$(awk '{print $1}' "$tarball.sha256")
if [[ $published != "$sha256" ]]; then
  echo "OpenSSL $release now publishes the checksum $published, not the pinned $sha256." >&2
  echo "The release may have been reissued. Review it and update RELEASES in $0." >&2
  exit 1
fi

# Verify with the pinned key in the private keyring.
gpg --batch --quiet --import "$KEY" 2>/dev/null
imported=$(gpg --batch --list-keys --with-colons |
  awk -F: '$1 == "pub" { seen = 1; next } seen && $1 == "fpr" { print $10; exit }')
if [[ $imported != "$KEY_FINGERPRINT" ]]; then
  echo "$KEY holds the key $imported, not the release key $KEY_FINGERPRINT." >&2
  exit 1
fi
if ! verification=$(gpg --batch --verify "$tarball.asc" "$tarball" 2>&1); then
  echo "$verification" >&2
  echo "The signature of $tarball is not valid." >&2
  exit 1
fi
printf '%s\n' "$verification" | grep -E 'Good signature|Primary key fingerprint' || true
gpgconf --kill all >/dev/null 2>&1 || true

# Always configure a new object tree from the exact verified bytes.
tar xzf "$tarball" -C "$run/src" --strip-components=1
for suffix in '' .asc .sha256; do
  mv -f -- "$tarball$suffix" "$work/download/$name.tar.gz$suffix"
done
cd -- "$run/build"
echo "Configuring $name for $prefix"
if ! "$run/src/config" --prefix="$prefix" --libdir=lib64 no-tests no-docs > configure.log 2>&1; then
  tail -n 30 -- configure.log >&2
  exit 1
fi
echo "Building $name in $run/build"
if ! make -j"${JOBS:-$(nproc)}" > make.log 2>&1; then
  tail -n 40 -- make.log >&2
  exit 1
fi
# Two builds can share a destination. Serialize install and verification.
exec {prefix_lock}<"$prefix"
flock "$prefix_lock"
if ! make install_sw install_ssldirs > install.log 2>&1; then
  tail -n 40 -- install.log >&2
  exit 1
fi
version=$(LD_LIBRARY_PATH="$prefix/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
  "$prefix/bin/openssl" version)
if [[ $version != "OpenSSL $release "* || $version != *"(Library: OpenSSL $release "* ]]; then
  echo "Installed CLI or runtime does not match OpenSSL $release: $version" >&2
  exit 1
fi
printf 'Installed %s in %s\n' "$version" "$prefix"
