#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measure stock age CLI encryption and the on-disk header for independent recipients."""
import argparse
import csv
from pathlib import Path
import random
import statistics
import subprocess
import sys
import tempfile
import time


def run(args, cwd, data=b""):
    p = subprocess.run(args, cwd=cwd, input=data, capture_output=True, timeout=60)
    if p.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed: {p.stderr.decode(errors='replace')[-600:]}")
    return p.stdout


def measure(cwd, file):
    start = time.perf_counter_ns()
    encrypted = run(["age", "-R", file], cwd)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    mac = encrypted.index(b"\n--- ")
    header = encrypted.index(b"\n", mac + 1) + 1
    return header, elapsed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--samples", type=int, default=15, help="timed CLI runs for each case (default 15)")
    args = p.parse_args()
    if args.samples < 1:
        p.error("samples must be positive")
    counts = (1, 4, 16)
    with tempfile.TemporaryDirectory(prefix="kaiburr-age-bench-") as tmp:
        work = Path(tmp)
        cases = {}
        for name in ("age-native-pq", "kaiburr1792-x25519"):
            recipients = []
            for i in range(max(counts)):
                key = str(work / f"{name}-{i}.key")
                if name == "age-native-pq":
                    run(["age-keygen", "-o", key], work)
                    pub = run(["age-keygen", "-y", key], work)
                    if not pub.startswith(b"age1pq1"):
                        raise ValueError("benchmark requires native post-quantum age-keygen by default")
                else:
                    pub = run(["age-plugin-kaiburr", "keygen", "-o", key], work)
                recipients.append(pub.rstrip(b"\n") + b"\n")
            for n in counts:
                file = work / f"{name}-{n}.txt"
                file.write_bytes(b"".join(recipients[:n]))
                cases[(name, n)] = file
                measure(work, file)
        rows = {k: [] for k in cases}
        schedule = list(cases) * args.samples
        random.Random(1792).shuffle(schedule)
        for case in schedule:
            rows[case].append(measure(work, cases[case]))
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(["suite", "recipients", "samples", "median_header_bytes", "median_cli_ms"])
        for (name, n), values in rows.items():
            sizes, times = zip(*values)
            writer.writerow([name, n, len(values), f"{statistics.median(sizes):g}",
                             f"{statistics.median(times):.3f}"])


if __name__ == "__main__":
    main()
