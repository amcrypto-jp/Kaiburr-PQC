# SPDX-License-Identifier: Apache-2.0
"""Summarize lab samples and render the median and p95 of HTTP/2 TTFB."""
import argparse
import csv
import math
from pathlib import Path
import sys

GROUPS = ["X25519", "X25519MLKEM768", "Kaiburr1792X25519Draft01", "Kaiburr4608X25519Draft01", "Kaiburr6144X25519Draft01"]
PROFILES = ["bridge", "rtt40", "rtt40-loss1"]
STATES = ["cold", "resumed", "reused"]
SUMMARY = ["profile", "offered_group", "state", "attempts", "ok", "error", "skipped", "p50_ttfb_ms", "p95_ttfb_ms"]


def statistics(rows):
    if not rows:
        raise ValueError("empty sample file")
    buckets = {}
    for row in rows:
        key = row["profile"], row["offered_group"], row["state"]
        if key[0] not in PROFILES or key[1] not in GROUPS or key[2] not in STATES:
            raise ValueError(f"unknown sample labels {key}")
        buckets.setdefault(key, []).append(row)
    stats = []
    for profile in PROFILES:
        for group in GROUPS:
            for state in STATES:
                data = buckets.get((profile, group, state), [])
                counts = {s: sum(r["status"] == s for r in data) for s in ["ok", "error", "skipped"]}
                if sum(counts.values()) != len(data):
                    raise ValueError("unknown sample status")
                timings = sorted(int(r["ttfb_us"]) for r in data if r["status"] == "ok")
                def quantile(q):
                    return timings[math.ceil(q * len(timings)) - 1] / 1000 if timings else None
                stats.append(dict(profile=profile, offered_group=group, state=state, attempts=len(data),
                                  **counts, p50_ttfb_ms=quantile(.5), p95_ttfb_ms=quantile(.95)))
    return stats


def summarize(rows, dest):
    writer = csv.DictWriter(dest, fieldnames=SUMMARY, lineterminator="\n")
    writer.writeheader()
    writer.writerows(statistics(rows))


def plot(rows, dest):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    from matplotlib.ticker import MaxNLocator

    stats = statistics(rows)
    series = {s: (color, offset) for s, color, offset in zip(
        STATES, ["#244f85", "#ad531f", "#16766d"], [.21, 0, -.21])}
    matplotlib.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "svg.hashsalt": "kaiburr-lab-1",
                                "svg.fonttype": "none", "axes.spines.top": False, "axes.spines.right": False,
                                "axes.spines.left": False, "axes.edgecolor": "#94a1ab", "text.color": "#192f40"})
    fig, axes = plt.subplots(1, 3, figsize=(12, 5.65), sharey=True)
    fig.subplots_adjust(left=.168, right=.975, bottom=.205, top=.706, wspace=.22)
    fig.text(.04, .926, "HTTP/2 time to first byte", fontsize=23, weight="bold")
    fig.text(.04, .867, "1 KiB authenticated WebDAV GET  •  Each segment runs from the median to the 95th percentile.", fontsize=11)
    handles = [Line2D([], [], marker="o", color=color, lw=2, markersize=5, label=label)
               for (color, _), label in zip(series.values(), ["Full handshake", "Resumed handshake", "Reused connection"])]
    fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(.035, .846), ncol=3,
               frameon=False, handlelength=1.5, columnspacing=2.4)
    titles = ["Local bridge", "40 ms added RTT", "40 ms RTT + 1% loss*"]
    labels = ["X25519", "X25519MLKEM768", "Kaiburr1792 + X25519", "Kaiburr4608 + X25519", "Kaiburr6144 + X25519"]
    for ax, profile, title in zip(axes, PROFILES, titles):
        ax.set_title(title, fontsize=12, loc="left", weight="bold", pad=13)
        ax.grid(axis="x", color="#dce3e7", lw=.8)
        ax.set_axisbelow(True)
        ax.set_xlabel("Milliseconds", color="#435764")
        ax.xaxis.set_major_locator(MaxNLocator(nbins=5, min_n_ticks=3))
        for r in stats:
            if r["profile"] != profile or r["ok"] == 0:
                continue
            color, offset = series[r["state"]]
            y = len(GROUPS) - 1 - GROUPS.index(r["offered_group"]) + offset
            median, tail = r["p50_ttfb_ms"], r["p95_ttfb_ms"]
            ax.plot([median, tail], [y, y], color=color, lw=2, solid_capstyle="round")
            ax.plot(median, y, "o", color=color, ms=3, mfc="white")
            ax.plot(tail, y, "o", color=color, ms=5)
        ax.set_xlim(left=0)
        ax.set_ylim(-.6, 4.6)
        ax.set_yticks(list(reversed(range(5))), labels)
        ax.tick_params(axis="y", length=0, pad=6)
    counts = [r["attempts"] for r in stats]
    attempts = str(min(counts)) if min(counts) == max(counts) else f"{min(counts)}–{max(counts)}"
    failed = sum(r["error"] for r in stats)
    skipped = sum(r["skipped"] for r in stats)
    fig.text(.04, .087, f"{attempts} trials per group and profile  •  {failed} request errors, {skipped} skipped  •  "
             "Nearest-rank percentiles of verified requests. Each panel has its own horizontal scale.", fontsize=9)
    fig.text(.04, .043, "* Independent 1% packet loss on each peer’s egress. All three Kaiburr groups use the Draft01 hybrid.", fontsize=9)
    fig.savefig(dest, format="svg", metadata={"Date": None, "Title": "Kaiburr interop lab: HTTP/2 time to first byte"})
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path, nargs="?")
    parser.add_argument("--plot", type=Path)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--svg-stdio", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.svg_stdio:
        plot(list(csv.DictReader(sys.stdin)), sys.stdout.buffer)
        return
    if not args.samples or not (args.plot or args.summary):
        parser.error("supply samples.csv and --plot and/or --summary")
    with args.samples.open(newline="") as src:
        rows = list(csv.DictReader(src))
    if args.summary:
        with args.summary.open("w", newline="") as dest:
            summarize(rows, dest)
    if args.plot:
        plot(rows, args.plot)


if __name__ == "__main__":
    main()
