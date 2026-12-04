#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
set -euo pipefail

if [[ $# -lt 1 || $# -gt 4 ]]; then
  echo "usage: $0 INSTALL_DIR [MODULE [DOC_DIR [INSTALL_LIBDIR]]]" >&2
  exit 2
fi

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
. "$ROOT/scripts/release-openssl.sh" runtime
LC_ALL=C KAIBURR_RELEASE_OPENSSL="$release_openssl_cli" python3 - "$ROOT/scripts" "$@" <<'PY'
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

VERSION = '1.0.0'
ABI = 'KAIBURR_' + VERSION
SCRIPTS = Path(sys.argv[1])
DOC_FILES = (SCRIPTS / 'package-docs.txt').read_text().splitlines()
OPENSSL = os.environ['KAIBURR_RELEASE_OPENSSL']


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(args, *, env=None):
    result = subprocess.run(args, env=env, capture_output=True, text=True)
    require(result.returncode == 0 and not result.stderr,
            f'{" ".join(args)} failed (exit {result.returncode}): {result.stderr.strip()}')
    return result.stdout


# Inspect without ldd or executing the module. Wide output avoids truncation
# and permits parsing GNU readelf's columns regardless of architecture.
def readelf_file(option, path):
    return run(['readelf', '-W', option, '--', str(path)])


def cet_features(path):
    features = set()
    for match in re.finditer(r'x86 feature: ([A-Z, ]+)', readelf_file('-n', path)):
        features.update(match[1].replace(',', ' ').split())
    return features & {'IBT', 'SHSTK'}


def system_libc():
    # The C library that this process itself uses, without assuming a layout.
    with open('/proc/self/maps', encoding='utf-8') as maps:
        for line in maps:
            path = line.rstrip('\n').partition('/')[2]
            if path.rpartition('/')[2] == 'libc.so.6':
                return Path('/' + path)
    raise ValueError('could not locate the C library of this process')


def openssl_major(version):
    match = re.match(r'OpenSSL ([0-9]+)\.([0-9]+)\.[0-9]+', version)
    require(match is not None, f'unrecognized OpenSSL version: {version}')
    major, minor = map(int, match.groups())
    require(major in (3, 4) and (major, minor) >= (3, 5),
            f'unsupported release OpenSSL ABI: {version}')
    return major


def check_elf(module, major):
    expected = {f'libcrypto.so.{major}', 'libc.so.6'}
    def readelf(option):
        return readelf_file(option, module)

    entries = []
    bind_now = False
    for line in readelf('-d').splitlines():
        match = re.match(r'^\s*0x[0-9a-f]+\s+\(([^)]+)\)\s*(.*)$', line)
        if not match:
            continue
        tag, value = match.groups()
        words = value.split()
        require(tag not in {'TEXTREL', 'RPATH', 'RUNPATH'}
                and not (tag in {'FLAGS', 'FLAGS_1'} and 'TEXTREL' in words),
                f'forbidden ELF dynamic entry: {tag} {value}')
        if (tag == 'BIND_NOW' or (tag == 'FLAGS' and 'BIND_NOW' in words)
                or (tag == 'FLAGS_1' and 'NOW' in words)):
            bind_now = True
        if tag == 'NEEDED':
            needed = re.fullmatch(r'Shared library: \[([^\[\]]+)\]', value.strip())
            require(needed, f'malformed DT_NEEDED entry: {value}')
            entries.append(needed[1])
    require(set(entries) == expected and len(entries) == len(expected),
            f'unexpected provider dependencies: {entries}; expected {sorted(expected)}')
    require(bind_now, 'missing BIND_NOW (full RELRO requires immediate binding)')

    headers = [line.split() for line in readelf('-l').splitlines()]
    stacks = [header for header in headers if header[:1] == ['GNU_STACK']]
    require(len(stacks) == 1, 'expected exactly one GNU_STACK program header')
    flags = ''.join(stacks[0][6:-1])
    require(flags in {'R', 'W', 'RW'}, f'invalid or executable GNU_STACK: {flags!r}')
    relro = [header for header in headers if header[:1] == ['GNU_RELRO']]
    require(len(relro) == 1 and len(relro[0]) >= 7 and int(relro[0][5], 16) > 0,
            'expected exactly one nonempty GNU_RELRO segment')

    init_count, version_count = 0, 0
    for line in readelf('--dyn-syms').splitlines():
        if not re.match(r'^\s*\d+:', line):
            continue
        fields = line.split(maxsplit=7)
        require(len(fields) >= 7, f'malformed dynamic symbol: {line}')
        _, value, size, kind, binding, visibility, section = fields[:7]
        if section == 'UND' or binding == 'LOCAL' or visibility in {'HIDDEN', 'INTERNAL'}:
            continue
        name = fields[7] if len(fields) == 8 else ''
        if (name == f'OSSL_provider_init@@{ABI}' and section.isdecimal()
                and (kind, binding, visibility) == ('FUNC', 'GLOBAL', 'DEFAULT')):
            init_count += 1
        elif (name == ABI and (kind, binding, visibility, section) == ('OBJECT', 'GLOBAL', 'DEFAULT', 'ABS')
              and size == '0' and re.fullmatch(r'0+', value)):
            # GNU ld emits an absolute version-node symbol; other linkers may not.
            version_count += 1
        else:
            raise ValueError(f'unexpected exported dynamic symbol: {line.strip()}')
    require(init_count == 1 and version_count <= 1,
            f'expected exactly one OSSL_provider_init@@{ABI} export and at most one version-node symbol')

    # A single object without the note strips the property from the module, and
    # a process that enforces it could then not load the provider.
    missing = cet_features(system_libc()) - cet_features(module)
    require(not missing, f'missing CET properties that the C library has: {", ".join(sorted(missing))}')


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f'duplicate SBOM JSON key: {key}')
        result[key] = value
    return result


def properties(obj):
    props = obj.get('properties')
    require(isinstance(props, list) and all(
        isinstance(p, dict) and isinstance(p.get('name'), str) and isinstance(p.get('value'), str)
        for p in props), 'invalid SBOM properties')
    return props


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as file:
        for block in iter(lambda: file.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def check_sbom(install, module, doc, major):
    with (doc / 'sbom.json').open(encoding='utf-8') as file:
        data = json.load(file, object_pairs_hook=unique_keys)
    require(isinstance(data, dict) and data.get('bomFormat') == 'CycloneDX'
            and data.get('specVersion') == '1.5', 'expected a CycloneDX 1.5 SBOM')
    require(type(data.get('version')) is int and data['version'] >= 1, 'invalid SBOM document version')
    serial = data.get('serialNumber')
    require(isinstance(serial, str) and re.fullmatch(
        r'urn:uuid:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-'
        r'[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}', serial), 'invalid SBOM serial number')
    metadata = data.get('metadata')
    require(isinstance(metadata, dict), 'invalid SBOM metadata')
    root = metadata.get('component')
    require(isinstance(root, dict) and root.get('type') == 'library'
            and root.get('name') == 'kaiburr-openssl-provider' and root.get('version') == VERSION,
            f'expected SBOM root component kaiburr-openssl-provider version {VERSION}')
    properties(metadata)
    linked = [p['value'] for p in properties(root) if p['name'] == 'kaiburr:linkedOpenSSLVersion']
    require(len(linked) == 1 and openssl_major(linked[0]) == major,
            'SBOM linked OpenSSL ABI does not match the selected release toolchain')

    paths = (module, *(doc / relative for relative in DOC_FILES))
    expected = {path.relative_to(install).as_posix(): path for path in paths}
    components = data.get('components')
    require(isinstance(components, list) and all(
        isinstance(c, dict) and isinstance(c.get('type'), str) for c in components),
        'invalid SBOM components')
    seen = set()
    for component in components:
        if component['type'] != 'file':
            continue
        installed_paths = [p['value'] for p in properties(component)
                           if p['name'] == 'kaiburr:installedPath']
        require(len(installed_paths) == 1, 'expected exactly one SBOM installedPath per file')
        relative = installed_paths[0]
        require(relative in expected, f'unexpected SBOM installed path: {relative!r}')
        require(relative not in seen, f'duplicate SBOM installed path: {relative!r}')
        seen.add(relative)
        hashes = component.get('hashes')
        require(isinstance(hashes, list) and all(
            isinstance(h, dict) and isinstance(h.get('alg'), str) and isinstance(h.get('content'), str)
            for h in hashes), f'invalid SBOM hashes: {relative}')
        digests = [h['content'] for h in hashes if h['alg'] == 'SHA-256']
        require(len(digests) == 1 and re.fullmatch(r'[0-9a-fA-F]{64}', digests[0]),
                f'expected exactly one SHA-256 digest: {relative}')
        require(digests[0].lower() == sha256(expected[relative]), f'SBOM SHA-256 mismatch: {relative}')
    require(seen == expected.keys(), f'missing SBOM installed paths: {sorted(expected.keys() - seen)}')


def check_doc_links(doc):
    # Inline Markdown links used in the shipped documentation.
    links = re.compile(r'\]\((?:<([^>\n]+)>|([^\s)]+))(?:\s+"[^"\n]*")?\)')
    for relative in DOC_FILES:
        page = doc / relative
        if page.suffix != '.md':
            continue
        for match in links.finditer(page.read_text(encoding='utf-8')):
            href = match[1] or match[2]
            url = urlsplit(href)
            if url.scheme or url.netloc or not url.path:
                continue
            target = (page.parent / unquote(url.path)).resolve()
            require(doc in target.parents and target.is_file(),
                    f'broken installed link in {relative}: {href}')


def check_provider(module, major, cli_version):
    # An absolute -provider path, not a name resolved in a guessed directory,
    # ensures these fresh openssl processes load the artifact we inspected.
    # Disable configuration that could preload a different provider.
    env = dict(os.environ, OPENSSL_CONF=os.devnull, OPENSSL_MODULES=str(module.parent))
    options = ['-provider', str(module), '-provider', 'default']
    providers = run([OPENSSL, 'list', '-providers', '-verbose', *options], env=env).splitlines()
    details = []
    if f'  {module}' in providers:
        for line in providers[providers.index(f'  {module}') + 1:]:
            if not line.startswith('    '):
                break
            details.append(line.strip())
    require({'name: kaiburr', f'version: {VERSION}', 'status: active'}.issubset(details),
            f'installed provider did not report active kaiburr version {VERSION}')
    require(any(line in ('build info: Kaiburr production provider (scalar)',
                         'build info: Kaiburr production provider (scalar and AVX2)')
                for line in details), 'expected a production Kaiburr build')
    kems = run([OPENSSL, 'list', '-kem-algorithms', *options], env=env).splitlines()
    suffix = f' @ {module}'
    names = {name.strip() for line in kems if line.endswith(suffix)
             for name in line[:-len(suffix)].strip(' {}').split(',')}
    require(names == {name for dim in (1792, 4608, 6144)
                      for name in (f'Kaiburr-{dim}', f'Kaiburr{dim}')},
            f'unexpected installed KEMs with default settings: {sorted(names)}')
    run([sys.executable, '-I', str(SCRIPTS / 'check-installed-provider.py'),
         str(module), str(major), cli_version], env=env)


def main():
    prefix, module_arg, doc_arg, libdir = (sys.argv[2:] + [''] * 3)[:4]
    requested_prefix = Path(os.path.abspath(prefix))
    install = requested_prefix.resolve(strict=True)
    require(install.is_dir(), f'not an install directory: {install}')

    def installed_path(arg):
        path = Path(os.path.abspath(arg))
        # Accept a symlink to the whole package, but do not allow a symlink
        # inside it to substitute a different installed manifest path.
        if path == requested_prefix or requested_prefix in path.parents:
            path = install / path.relative_to(requested_prefix)
        require((path == install or install in path.parents) and path.resolve(strict=True) == path,
                f'expected a path inside the install without symlinks: {path}')
        return path

    default_module = install / (libdir or 'lib') / 'ossl-modules' / 'kaiburr.so'
    module = installed_path(module_arg or default_module)
    doc = installed_path(doc_arg or install / 'share/doc/kaiburr_provider')
    require(module.name == 'kaiburr.so' and module.parent.name == 'ossl-modules' and module.is_file(),
            f'invalid installed provider path: {module}')
    if libdir:
        require(module == default_module, f'provider path does not match INSTALL_LIBDIR: {libdir}')
    require(doc.is_dir(), f'invalid installed documentation directory: {doc}')
    for name in (*DOC_FILES, 'sbom.json'):
        path = doc / name
        require(path.is_file() and path.resolve() == path, f'missing or invalid installed file: {path}')

    # Walk the dedicated stage, including hidden entries and empty directories.
    expected_files = {module, *(doc / name for name in (*DOC_FILES, 'sbom.json'))}
    expected_dirs = {parent for path in expected_files for parent in path.parents}
    def walk_error(error):
        raise error
    for directory, dirs, files in os.walk(install, onerror=walk_error):
        for name in dirs:
            path = Path(directory) / name
            require(path in expected_dirs and not path.is_symlink(), f'unexpected staged entry: {path}')
        for name in files:
            path = Path(directory) / name
            require(path in expected_files, f'unexpected staged entry: {path}')

    version = run([OPENSSL, 'version'], env=dict(os.environ, OPENSSL_CONF=os.devnull)).strip()
    major = openssl_major(version)
    if '(Library: ' in version:
        tool, library = version.split(' (Library: ', 1)
        require(library.endswith(')') and openssl_major(library[:-1]) == major
                and tool.split()[1] == library[:-1].split()[1],
                'OpenSSL CLI and runtime version mismatch')
    check_elf(module, major)
    check_sbom(install, module, doc, major)
    check_doc_links(doc)
    check_provider(module, major, version.split()[1])
    print(f'Release validation passed: {module}')


try:
    main()
except (OSError, ValueError) as error:
    sys.exit(f'Release validation failed: {error}')
PY
