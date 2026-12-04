#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
# Regression tests for the release gate, using copies of a known-good install.
set -euo pipefail

if [[ $# != 1 && $# != 3 ]]; then
  echo "usage: $0 INSTALL_DIR [MODULE_RELATIVE_PATH DOC_RELATIVE_PATH]" >&2
  exit 2
fi
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
. "$ROOT/scripts/release-openssl.sh" runtime
source=$(realpath -- "$1")
module_rel=${2:-lib/ossl-modules/kaiburr.so}
doc_rel=${3:-share/doc/kaiburr_provider}
libdir=${module_rel%/ossl-modules/kaiburr.so}
validate="$ROOT/scripts/validate-release.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
fixture="$work/install"
module="$fixture/$module_rel"
sbom="$fixture/$doc_rel/sbom.json"

# Python optimization must not remove any release checks.
export PYTHONOPTIMIZE=2
"$validate" "$source" "$source/$module_rel" "$source/$doc_rel" "$libdir"

fresh() {
  rm -rf -- "$fixture"
  cp -a -- "$source" "$fixture"
}

validate_fixture() {
  "$validate" "$fixture" "$module" "$fixture/$doc_rel" "$libdir"
}

reject() {
  local expected=$1
  shift
  if "$@" >"$work/output" 2>&1; then
    echo "Validator accepted a fixture expected to fail: $expected" >&2
    exit 1
  fi
  if ! grep -Fq -- "$expected" "$work/output"; then
    echo "Validator failed for the wrong reason (expected $expected):" >&2
    printf '%s\n' "$(< "$work/output")" >&2
    exit 1
  fi
}

edit_sbom() {
  local target=${2:-"$module"}
  python3 - "$sbom" "$target" "${target#"$fixture/"}" "$1" <<'PY'
import hashlib
import json
import sys
import uuid
from pathlib import Path

sbom, target = map(Path, sys.argv[1:3])
relative, edit = sys.argv[3:]
data = json.loads(sbom.read_text())
files = data['components']
component = next(c for c in files if any(p['value'] == relative for p in c['properties']))
if edit == 'repath':
    next(p for p in component['properties'] if p['name'] == 'kaiburr:installedPath')['value'] = (
        'elsewhere/ossl-modules/kaiburr.so')
elif edit == 'omit':
    files[:] = [c for c in files if c['name'] != 'NOTICE.md']
elif edit == 'duplicate':
    files.append(component)
elif edit == 'version':
    data['version'] = True
elif edit == 'root-version':
    data['metadata']['component']['version'] = '0.0.0'
elif edit == 'openssl-abi':
    next(p for p in data['metadata']['component']['properties']
         if p['name'] == 'kaiburr:linkedOpenSSLVersion')['value'] = (
            'OpenSSL 3.5.5' if 'OpenSSL 4.' in str(data['metadata']['component']) else 'OpenSSL 4.1.0')
elif edit == 'rehash':
    next(h for h in component['hashes'] if h['alg'] == 'SHA-256')['content'] = (
        hashlib.sha256(target.read_bytes()).hexdigest())
    del data['serialNumber']
    canonical = json.dumps(data, sort_keys=True, separators=(',', ':')).encode('utf-8')
    name = 'urn:kaiburr:sbom:sha256:' + hashlib.sha256(canonical).hexdigest()
    data['serialNumber'] = uuid.uuid5(uuid.NAMESPACE_URL, name).urn
else:
    sys.exit(f'unknown SBOM edit: {edit}')
sbom.write_text(json.dumps(data))
PY
}

# The same build reproduces its SBOM, while different module bytes from the
# same source must identify a different document.
mkdir "$work/build"
cp -- "$source/$module_rel" "$work/kaiburr.so"
export SBOM_TEST_OPENSSL="$release_openssl_cli"
cat > "$work/openssl-version" <<'SH'
#!/bin/sh
exec "$SBOM_TEST_OPENSSL" version
SH
chmod +x "$work/openssl-version"
generate_sbom() {
  "$ROOT/scripts/generate-sbom.sh" "$work/build" "$ROOT" "$work/kaiburr.so" \
    cc "$libdir" "$work/openssl-version" "$doc_rel"
}
generate_sbom
cp -- "$work/build/sbom.json" "$work/first.json"
generate_sbom
cmp "$work/first.json" "$work/build/sbom.json"
printf '\0' >> "$work/kaiburr.so"
generate_sbom
python3 - "$work/first.json" "$work/build/sbom.json" <<'PYTHON'
import json
import sys
import uuid

with open(sys.argv[1]) as a, open(sys.argv[2]) as b:
    first, second = (uuid.UUID(json.load(doc)['serialNumber']) for doc in (a, b))
if first == second or first.version != 5 or second.version != 5:
    sys.exit('SBOM serials must be distinct UUIDv5 values for different module bytes')
PYTHON

fresh
edit_sbom repath
reject 'unexpected SBOM installed path' validate_fixture
fresh
edit_sbom omit
reject 'missing SBOM installed paths' validate_fixture
fresh
edit_sbom duplicate
reject 'duplicate SBOM installed path' validate_fixture
fresh
edit_sbom version
reject 'invalid SBOM document version' validate_fixture
fresh
edit_sbom root-version
reject 'expected SBOM root component' validate_fixture
fresh
edit_sbom openssl-abi
reject 'SBOM linked OpenSSL ABI' validate_fixture
fresh
printf '\nchanged\n' >> "$fixture/$doc_rel/third_party/kyber/NOTICE.md"
reject 'SBOM SHA-256 mismatch' validate_fixture
fresh
printf '\n[Missing example](examples/missing.cnf)\n' >> "$fixture/$doc_rel/README.md"
edit_sbom rehash "$fixture/$doc_rel/README.md"
reject 'broken installed link in README.md: examples/missing.cnf' validate_fixture
fresh
printf '\0' >> "$module"
reject 'SBOM SHA-256 mismatch' validate_fixture
fresh
mkdir -p "$fixture/link/ossl-modules"
ln -s "$module" "$fixture/link/ossl-modules/kaiburr.so"
reject 'expected a path inside the install without symlinks' "$validate" "$fixture" \
  "$fixture/link/ossl-modules/kaiburr.so" "$fixture/$doc_rel"

# Use real ELF fixtures for symbol and linker-flag regressions. The stub is
# never expected to initialize as a provider and uses the release ABI node.
printf '%s\n' 'KAIBURR_1.0.0 { global: OSSL_provider_init; public_data; public_weak; local: *; };' > "$work/versions.map"
cat > "$work/stub.c" <<'C'
int OSSL_provider_init(void) { return 0; }
#ifdef EXPORT_DATA
int public_data = 42;
#endif
#ifdef EXPORT_WEAK
__attribute__((weak)) void public_weak(void) {}
#endif
C
cli_version=$("$release_openssl_cli" version)
crypto_abi=${cli_version#OpenSSL }
crypto_abi=${crypto_abi%%.*}
fixture_link=()
if [[ -n $release_openssl_libdir ]]; then
  fixture_link+=("-L$release_openssl_libdir")
fi
link_fixture() {
  cc -fPIC -shared "$work/stub.c" -o "$module" \
    -Wl,--version-script,"$work/versions.map" -Wl,-z,noexecstack,-z,relro,-z,now \
    "${fixture_link[@]}" -Wl,--no-as-needed "-l:libcrypto.so.$crypto_abi" -lc "$@"
}

fresh
link_fixture -DEXPORT_DATA
reject 'unexpected exported dynamic symbol:' validate_fixture
fresh
link_fixture -DEXPORT_WEAK
reject 'unexpected exported dynamic symbol:' validate_fixture
fresh
link_fixture -Wl,-z,execstack
reject 'executable GNU_STACK' validate_fixture
fresh
link_fixture -Wl,-z,norelro
reject 'expected exactly one nonempty GNU_RELRO segment' validate_fixture
fresh
link_fixture -Wl,-z,lazy
reject 'missing BIND_NOW' validate_fixture
fresh
link_fixture -Wl,--disable-new-dtags,-rpath,/unexpected
reject 'forbidden ELF dynamic entry: RPATH' validate_fixture
fresh
link_fixture -Wl,--enable-new-dtags,-rpath,/unexpected
reject 'forbidden ELF dynamic entry: RUNPATH' validate_fixture
fresh
link_fixture -l:libm.so.6
reject 'unexpected provider dependencies' validate_fixture

if readelf -n "$source/$module_rel" | grep -q 'x86 feature:.*SHSTK'; then
  fresh
  link_fixture -fcf-protection=none
  reject 'missing CET properties' validate_fixture
fi

# Check that a readelf failure is fatal even with valid output, then exercise
# missing program headers and TEXTREL in the dynamic flags.
export REAL_READELF=$(command -v readelf)
mkdir "$work/bin"
cat > "$work/bin/readelf" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "${READELF_TEST:-}:$2" in
  "$2:$2") "$REAL_READELF" "$@"; exit 70 ;;
  missing-stack:-l) "$REAL_READELF" "$@" | grep -v GNU_STACK ;;
  textrel:-d)
    "$REAL_READELF" "$@"
    printf '%s\n' ' 0x000000000000001e (FLAGS)              BIND_NOW TEXTREL'
    ;;
  *) exec "$REAL_READELF" "$@" ;;
esac
SH
chmod +x "$work/bin/readelf"
fresh
for option in -d -l --dyn-syms; do
  READELF_TEST=$option PATH="$work/bin:$PATH" reject 'failed (exit 70)' validate_fixture
done
READELF_TEST=missing-stack PATH="$work/bin:$PATH" reject 'expected exactly one GNU_STACK' validate_fixture
READELF_TEST=textrel PATH="$work/bin:$PATH" reject 'forbidden ELF dynamic entry: FLAGS' validate_fixture

# A valid module on the search path must not mask a staged stub.
fresh
decoy="$work/decoy"
mkdir -p "$decoy"
cp -- "$module" "$decoy/kaiburr.so"
OPENSSL_MODULES="$decoy" validate_fixture
link_fixture
edit_sbom rehash
OPENSSL_MODULES="$decoy" reject 'openssl list -providers' validate_fixture

fresh
touch "$fixture/$libdir/ossl-modules/.sidecar"
reject 'unexpected staged entry' validate_fixture
fresh
ln -s nowhere "$fixture/extra-link"
reject 'unexpected staged entry' validate_fixture
fresh
mkdir "$fixture/empty"
reject 'unexpected staged entry' validate_fixture

# Check artifact identity separately from the EVP probe's failure diagnostics.
if [[ -n ${KAIBURR_RELEASE_TEST_MODULE:-} ]]; then
  fresh
  cp -- "$KAIBURR_RELEASE_TEST_MODULE" "$module"
  edit_sbom rehash
  reject 'expected a production Kaiburr build' validate_fixture
  probe=(python3 -I "$ROOT/scripts/check-installed-provider.py" "$module" "$crypto_abi"
         "$(awk '{print $2}' <<< "$cli_version")")
  OPENSSL_CONF=/dev/null "${probe[@]}"
  OPENSSL_CONF=/dev/null KAIBURR_TEST_X25519_ZERO_RESULT=1 reject 'installed provider self-test failed' "${probe[@]}"
  OPENSSL_CONF=/dev/null KAIBURR_TEST_FAIL_RAND=1 reject 'Kaiburr-1792: key generation failed' "${probe[@]}"
  OPENSSL_CONF=/dev/null KAIBURR_TEST_FAIL_X25519=1 reject 'Kaiburr1792X25519Draft01: key generation failed' "${probe[@]}"
fi

printf 'Release validation regressions passed.\n'
