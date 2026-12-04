# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
"""Bound compiler-visible C call paths using the actual backend objects."""
import argparse
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
import re

FRAME = re.compile(r'^node: \{ title: "([^"]+)" label: ".*\\n(\d+) bytes \(([^)]*)\)"')
EDGE = re.compile(r'^edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"')
BUDGET = 8192


def check_variant(name, objects):
    frames = {}
    calls = defaultdict(set)
    for obj in map(Path, objects):
        if obj.name.endswith(('.S.o', '.S.obj')):
            continue
        for line in obj.with_suffix('.ci').read_text().splitlines():
            frame = FRAME.match(line)
            if frame:
                symbol, size, kind = frame.groups()
                if kind == 'dynamic':
                    raise ValueError(f'{name}: unbounded stack frame in {symbol}')
                frames[symbol] = int(size)
            edge = EDGE.match(line)
            if edge:
                caller, callee = edge.groups()
                calls[caller].add(callee)

    # External calls and handwritten assembly have no GCC frame information.
    # The guarded async handshake test exercises those paths in libssl too.
    @lru_cache(maxsize=None)
    def depth(symbol):
        children = (depth(callee) for callee in calls[symbol] if callee in frames)
        return frames[symbol] + max(children, default=0)

    for operation in ('keypair_derand', 'enc_derand', 'dec'):
        symbol = f'{name}_{operation}'
        peak = depth(symbol)
        if peak > BUDGET:
            raise ValueError(f'{symbol}: {peak} bytes exceeds the {BUDGET}-byte C stack budget')
        print(f'{symbol}: {peak} bytes in compiler-visible C frames')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--variant', nargs='+', action='append', required=True)
    for variant, *files in parser.parse_args().variant:
        check_variant(variant, files)
