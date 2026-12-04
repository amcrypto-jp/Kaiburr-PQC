#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
set -euo pipefail

usage() {
  echo "usage: $0 BUILD_DIR SOURCE_DIR MODULE CC INSTALL_LIBDIR OPENSSL_VERSION_HELPER" >&2
  echo "   or: $0 BUILD_DIR SOURCE_DIR [MODULE [CC [INSTALL_LIBDIR [OPENSSL_VERSION_HELPER [DOC_DIR]]]]]" >&2
  exit 2
}
if [[ $# -ne 2 && $# -ne 6 && $# -ne 7 ]]; then
  usage
fi
[[ -d "$1" && -d "$2" ]] || { echo "build/source directory does not exist" >&2; exit 1; }
BUILD_DIR=$(cd "$1" && pwd)
SOURCE_DIR=$(cd "$2" && pwd)
MODULE=${3:-"$BUILD_DIR/kaiburr.so"}
CC=${4:-cc}
INSTALL_LIBDIR=${5:-lib}
OPENSSL_VERSION_HELPER=${6:-}
DOC_DIR=${7:-share/doc/kaiburr_provider}
[[ -f "$MODULE" ]] || { echo "missing provider: $MODULE" >&2; exit 1; }
command -v python3 >/dev/null
command -v "$CC" >/dev/null

cache_value() {
  local key=$1 cache="$BUILD_DIR/CMakeCache.txt" line
  [[ -f "$cache" ]] || return 0
  while IFS= read -r line; do
    case "$line" in
      "$key":*=*) printf '%s\n' "${line#*=}"; return 0 ;;
    esac
  done < "$cache"
}
first_line() {
  local line
  IFS= read -r line || true
  printf '%s\n' "$line"
}

# Use the compiler and OpenSSL selected by CMake, rather than whichever tools
# happen to be first on PATH when the SBOM target is built.
if [[ $# -eq 2 ]]; then
  MODULE=$(cache_value KAIBURR_MODULE)
  MODULE=${MODULE:-"$BUILD_DIR/kaiburr.so"}
  CC=$(cache_value CMAKE_C_COMPILER)
  CC=${CC:-cc}
  INSTALL_LIBDIR=$(cache_value CMAKE_INSTALL_LIBDIR)
  INSTALL_LIBDIR=${INSTALL_LIBDIR:-lib}
  OPENSSL_VERSION=$(cache_value OPENSSL_VERSION)
fi
[[ -f "$MODULE" ]] || { echo "missing provider: $MODULE" >&2; exit 1; }
if [[ -n "$OPENSSL_VERSION_HELPER" ]]; then
  [[ -x "$OPENSSL_VERSION_HELPER" ]] || {
    echo "missing OpenSSL version helper: $OPENSSL_VERSION_HELPER" >&2
    exit 1
  }
  OPENSSL_VERSION=$("$OPENSSL_VERSION_HELPER" | first_line)
fi
# Older CMake versions did not expose OPENSSL_VERSION in their cache.  Keep
# this fallback only for the legacy two-argument invocation; new callers must
# pass the version of the OpenSSL library selected by CMake explicitly.
if [[ -z "$OPENSSL_VERSION" && $# -eq 2 ]]; then
  OPENSSL_VERSION=$(openssl version | first_line)
fi
[[ -n "$OPENSSL_VERSION" ]] || {
  echo "missing CMake-linked OpenSSL version" >&2
  exit 2
}

SBOM_CC_VERSION=$("$CC" --version | first_line)
if git -C "$SOURCE_DIR" ls-files --error-unmatch -- CMakeLists.txt scripts/generate-sbom.sh >/dev/null 2>&1; then
  SBOM_SOURCE_COMMIT=$(git -C "$SOURCE_DIR" rev-parse HEAD 2>/dev/null || true)
  SBOM_COMMIT_DATE=$(git -C "$SOURCE_DIR" show -s --format=%cI HEAD 2>/dev/null || true)
else
  SBOM_SOURCE_COMMIT=''
  SBOM_COMMIT_DATE=''
fi
# This is a reproducible, read-only tree-archive marker.  In an archive or a
# copied source tree there need not be a .git directory (or git at all).
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
SBOM_TREE_ARCHIVE_MARKER=$(python3 - "$SOURCE_DIR" "$BUILD_DIR" "$SBOM_SOURCE_COMMIT" <<'PY'
import hashlib
import os
import subprocess
import sys
from pathlib import Path

source = Path(sys.argv[1])
build = Path(sys.argv[2])
h = hashlib.sha256()
if sys.argv[3]:
    # Ignored files are not release sources. Read the actual contents of the
    # tracked paths so the marker also describes ad hoc, dirty SBOM builds.
    tracked = subprocess.check_output(['git', '-C', str(source), 'ls-files', '-z', '--', '.'])
    files = [source / os.fsdecode(name) for name in set(tracked.split(b'\0')) if name]
    files = [path for path in files if path.is_file()]
else:
    pruned = {source / '.git', source / '.deps', source / 'build', build}
    files = []
    for root, dirs, names in os.walk(source):
        dirs[:] = [d for d in dirs if Path(root, d) not in pruned and d != '.git']
        files.extend(Path(root, name) for name in names if Path(root, name).is_file())
for path in sorted(files, key=lambda p: p.relative_to(source).as_posix()):
    h.update(path.relative_to(source).as_posix().encode() + b'\0')
    h.update(hashlib.sha256(path.read_bytes()).hexdigest().encode() + b'\n')
print(h.hexdigest())
PY
)
[[ ${#SBOM_TREE_ARCHIVE_MARKER} -eq 64 ]] || {
  echo "could not create source tree archive marker" >&2
  exit 1
}
export SBOM_BUILD_DIR="$BUILD_DIR"
export SBOM_SOURCE_DIR="$SOURCE_DIR"
export SBOM_MODULE="$MODULE"
export SBOM_INSTALL_LIBDIR="$INSTALL_LIBDIR"
export SBOM_DOC_DIR="$DOC_DIR"
export SBOM_MODULE_SHA256=$(sha256sum "$MODULE" | awk '{print $1}')
export SBOM_SOURCE_COMMIT SBOM_COMMIT_DATE SBOM_TREE_ARCHIVE_MARKER
export SBOM_OPENSSL_VERSION="$OPENSSL_VERSION"
export SBOM_CC_VERSION
export SBOM_BUILD_TYPE=$(cache_value CMAKE_BUILD_TYPE)
export SBOM_AVX2=$(cache_value KAIBURR_ENABLE_AVX2)
export SBOM_TIMING=$(cache_value KAIBURR_ENABLE_TIMING_TESTS)
export SBOM_HARDENING=$(cache_value KAIBURR_ENABLE_HARDENING)
export SBOM_REPRODUCIBLE=$(cache_value KAIBURR_ENABLE_REPRODUCIBLE)
export SBOM_AVX2=${SBOM_AVX2:-OFF}
export SBOM_TIMING=${SBOM_TIMING:-OFF}
export SBOM_HARDENING=${SBOM_HARDENING:-OFF}
export SBOM_REPRODUCIBLE=${SBOM_REPRODUCIBLE:-OFF}

python3 - <<'PY'
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

build = Path(os.environ['SBOM_BUILD_DIR'])
source = Path(os.environ['SBOM_SOURCE_DIR'])
module = Path(os.environ['SBOM_MODULE'])
lib_dir = os.environ['SBOM_INSTALL_LIBDIR'].strip('/')
doc_dir = os.environ['SBOM_DOC_DIR'].strip('/')

def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

def prop(name, value):
    # Empty values are useful evidence too: e.g. an archive has no commit.
    return {'name': name, 'value': str(value)}

def hashes(path):
    return [{'alg': 'SHA-256', 'content': sha256(path)}]

def file_component(name, installed_path, path):
    return {
        'type': 'file',
        'bom-ref': 'file:' + installed_path,
        'name': name,
        'hashes': hashes(path),
        'properties': [prop('kaiburr:installedPath', installed_path)],
    }

def optional_prop(name, value):
    return [prop(name, value)] if value else []

commit = os.environ['SBOM_SOURCE_COMMIT']
commit_date = os.environ['SBOM_COMMIT_DATE']
tree_marker = os.environ['SBOM_TREE_ARCHIVE_MARKER']
timestamp = commit_date or datetime.fromtimestamp(
    int(os.environ['SOURCE_DATE_EPOCH']), timezone.utc).isoformat().replace('+00:00', 'Z')
module_path = (lib_dir + '/' if lib_dir else '') + 'ossl-modules/' + module.name
doc_files = (source / 'scripts/package-docs.txt').read_text().splitlines()

root = {
    'type': 'library',
    'bom-ref': 'pkg:generic/kaiburr-openssl-provider@1.0.0',
    'name': 'kaiburr-openssl-provider',
    'version': '1.0.0',
    'scope': 'required',
    'licenses': [{'license': {'id': 'Apache-2.0'}}],
    'externalReferences': [
        {'type': 'vcs', 'url': 'https://github.com/pq-crystals/kyber',
         'comment': 'Kyber source commit 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882'},
        {'type': 'other', 'url': 'https://github.com/swechchhaad/kaiburr-c',
         'comment': 'External KAT interoperability oracle at 21c01b890c346301d7cfc4265274d361890626ce; no source vendored'},
    ],
    'properties': (
        optional_prop('kaiburr:sourceCommit', commit) +
        [prop('kaiburr:sourceTreeArchiveMarker', tree_marker),
         prop('kaiburr:sourceTreeArchiveMarkerAlgorithm',
              'sha256 over sorted files (Git tracked or archive source): '
              'relative-path + NUL + file-sha256 + newline'),
         prop('kaiburr:sourceRevisionAvailable', 'true' if commit else 'false'),
         prop('kaiburr:buildType', os.environ['SBOM_BUILD_TYPE']),
         prop('kaiburr:compiler', os.environ['SBOM_CC_VERSION']),
         prop('kaiburr:linkedOpenSSLVersion', os.environ['SBOM_OPENSSL_VERSION']),
         prop('kaiburr:option:KAIBURR_ENABLE_AVX2', os.environ['SBOM_AVX2']),
         prop('kaiburr:option:KAIBURR_ENABLE_TIMING_TESTS', os.environ['SBOM_TIMING']),
         prop('kaiburr:option:KAIBURR_ENABLE_HARDENING', os.environ['SBOM_HARDENING']),
         prop('kaiburr:option:KAIBURR_ENABLE_REPRODUCIBLE', os.environ['SBOM_REPRODUCIBLE'])]
    ),
}

sbom = {
    'bomFormat': 'CycloneDX',
    'specVersion': '1.5',
    'version': 1,
    'metadata': {
        'timestamp': timestamp,
        'component': root,
        'properties': [
            prop('kaiburr:hybridProtocol', 'KaiburrHybridTLS13-Draft01'),
            prop('kaiburr:sourceDescription',
                 'local Git worktree' if commit else 'source tree without Git metadata'),
            prop('kaiburr:sourceCommit', commit),
            prop('kaiburr:sourceTreeArchiveMarker', tree_marker),
            prop('kaiburr:kyberRepository', 'https://github.com/pq-crystals/kyber'),
            prop('kaiburr:kyberCommit', '4768bd37c02f9c40a46cb49d4d1f4d5e612bb882'),
            prop('kaiburr:kyberLicense', 'CC0 OR Apache-2.0'),
            prop('kaiburr:interoperabilityOracleRepository', 'https://github.com/swechchhaad/kaiburr-c'),
            prop('kaiburr:interoperabilityOracleCommit', '21c01b890c346301d7cfc4265274d361890626ce'),
            prop('kaiburr:interoperabilityOracleUsage', 'external KAT only; no source vendored'),
        ],
    },
    'components': [
        file_component(module.name, module_path, module),
        *(file_component(Path(path).name, doc_dir + '/' + path, source / path)
          for path in doc_files),
    ],
}
# A document identity includes the binary, toolchain, options and install paths.
canonical = json.dumps(sbom, sort_keys=True, separators=(',', ':')).encode('utf-8')
name = 'urn:kaiburr:sbom:sha256:' + hashlib.sha256(canonical).hexdigest()
sbom['serialNumber'] = uuid.uuid5(uuid.NAMESPACE_URL, name).urn
with (build / 'sbom.json').open('w') as f:
    json.dump(sbom, f, indent=2, sort_keys=True)
    f.write('\n')
PY
