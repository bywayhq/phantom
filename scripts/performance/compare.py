"""Summarize paired benchmark reports from the same host and workload."""

import argparse
import json
import statistics
from collections import defaultdict
from pathlib import Path

METRICS = ("p50_ns", "p95_ns", "p99_ns", "sampled_peak_rss")


def load(path):
    rows = defaultdict(dict)
    revisions = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        revisions.add(row["revision"])
        key = (row["client"], row["size"], row["platform"], len(row["samples_ns"]))
        if row["run"] in rows[key]:
            raise ValueError(f"duplicate run for {key}")
        rows[key][row["run"]] = row
    if len(revisions) != 1:
        raise ValueError(f"expected one revision in {path}")
    return rows


def compare(before, after):
    if before.keys() != after.keys():
        raise ValueError("client, size, platform or sample count differs")
    for key in sorted(before):
        if before[key].keys() != after[key].keys():
            raise ValueError(f"unpaired runs for {key}")
        for metric in METRICS:
            old, new = (
                statistics.median(r[metric] for r in report[key].values())
                for report in (before, after)
            )
            yield key[0], key[1], metric, old, new, 100 * (new / old - 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument(
        "--limit-percent",
        type=float,
        help="fail if any median increases by more than this percentage",
    )
    args = parser.parse_args()
    failed = False
    for client, size, metric, old, new, delta in compare(
        load(args.before), load(args.after)
    ):
        print(
            f"{client:12} {size:8} {metric:20} {old:12.1f} {new:12.1f} {delta:+7.1f}%"
        )
        if args.limit_percent is not None and delta > args.limit_percent:
            failed = True
    raise SystemExit(int(failed))
