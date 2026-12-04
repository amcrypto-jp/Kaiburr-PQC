#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
A="$ROOT/build/repro-a"
B="$ROOT/build/repro-b"
PACKAGE="$ROOT/build/package"

"$ROOT/scripts/reproducible-build.sh" "$A" "$B"
staging=$(mktemp -d "$ROOT/build/package.XXXXXX")
trap 'rm -rf -- "$staging"' EXIT
env -u DESTDIR cmake --install "$A" --config Release --prefix "$staging/a"
env -u DESTDIR cmake --install "$B" --config Release --prefix "$staging/b"
diff -qr --no-dereference -- "$staging/a" "$staging/b"
printf 'Staged install trees have identical paths and file contents.\n'

# CMake records the effective install paths, including computed defaults that
# may not be in CMakeCache.txt (e.g., GNUInstallDirs' CMAKE_INSTALL_DOCDIR).
module=''
sbom=''
while IFS= read -r path || [[ -n "$path" ]]; do
  if [[ "$path" != "$staging/a/"* || ! -f "$path" ]]; then
    echo "Unexpected path in CMake install manifest: $path" >&2
    exit 1
  fi
  case "$path" in
    */ossl-modules/kaiburr.so)
      [[ -z "$module" ]] || { echo 'Multiple installed providers in CMake manifest.' >&2; exit 1; }
      module=$path
      ;;
    */sbom.json)
      [[ -z "$sbom" ]] || { echo 'Multiple installed SBOMs in CMake manifest.' >&2; exit 1; }
      sbom=$path
      ;;
  esac
done < "$A/install_manifest.txt"
if [[ -z "$module" || -z "$sbom" ]]; then
  echo 'CMake did not install both the provider and SBOM.' >&2
  exit 1
fi
cmp -- "$A/kaiburr.so" "$module"
"$ROOT/scripts/validate-release.sh" "$staging/a" "$module" "${sbom%/*}"

# Publish the validated install as-is, without a third CMake install.
rm -rf -- "$PACKAGE"
mv -T -- "$staging/a" "$PACKAGE"
printf 'Release package: %s\n' "$PACKAGE"
printf 'Installed provider SHA-256: '
sha256sum < "$PACKAGE/${module#"$staging/a/"}" | awk '{print $1}'

name=$(python3 - "$PACKAGE/${sbom#"$staging/a/"}" <<'PY'
import json
import platform
import sys

with open(sys.argv[1]) as f:
    component = json.load(f)["metadata"]["component"]
openssl = next(p["value"] for p in component["properties"] if p["name"] == "kaiburr:linkedOpenSSLVersion")
print(f"kaiburr-{component['version']}-linux-{platform.machine()}-openssl-{openssl.split()[1]}")
PY
)
epoch=$(git -C "$ROOT" show -s --format=%ct HEAD)
archive="$ROOT/build/$name.tar.gz"
LC_ALL=C tar --format=gnu --sort=name --mtime="@$epoch" --owner=0 --group=0 \
  --numeric-owner --mode='u=rwX,go=rX' --transform="s,^package,$name," \
  -C "$ROOT/build" -cf - package | gzip -n -9 > "$staging/archive.tar.gz"
mv -T -- "$staging/archive.tar.gz" "$archive"
sha256sum -- "$archive"
