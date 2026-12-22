"""Summarize paired benchmark reports from the same host and workload."""

import argparse
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path

BUDGETS = {"p50_ns": 10, "p95_ns": 15, "p99_ns": 35, "sampled_peak_rss": 10}
METRICS = tuple(BUDGETS)
CONTROLS = {"http.client", "node:http", "net/http"}
CLIENTS = {"rust", "node", "go", "python", "async"}


def check_workload(rows):
    expected = {
        (name, size) for name in CLIENTS | CONTROLS for size in (256, 65536, 1048576)
    }
    if {(key[0], key[1]) for key in rows} != expected or len(rows) != len(expected):
        raise ValueError("budget requires the complete client matrix")
    environments = {key[2:] for key in rows}
    if len(environments) != 1:
        raise ValueError("inconsistent benchmark environment")
    system, count, affinity = environments.pop()
    if (
        not system.startswith("Linux")
        or len(set(affinity)) != 2
        or None in affinity
        or count < 410
    ):
        raise ValueError("pin two Linux CPUs and measure at least 400 requests per run")
    rounds = len(next(iter(rows.values())))
    if rounds < 5 or any(set(r) != set(range(rounds)) for r in rows.values()):
        raise ValueError("budget requires at least five complete rounds")


def load(path):
    rows = defaultdict(dict)
    revisions = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        revisions.add(row["revision"])
        key = (
            row["client"],
            row["size"],
            row["platform"],
            len(row["samples_ns"]),
            tuple(row.get("affinity", [])),
        )
        if any(not math.isfinite(row[m]) or row[m] <= 0 for m in METRICS):
            raise ValueError(f"invalid measurement for {key}")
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
    limits = parser.add_mutually_exclusive_group()
    limits.add_argument(
        "--budget", action="store_true", help="enforce Linux latency and RSS budgets"
    )
    limits.add_argument(
        "--limit-percent",
        type=float,
        help="fail if any median increases by more than this percentage",
    )
    args = parser.parse_args()
    before, after = load(args.before), load(args.after)
    if args.budget:
        check_workload(before)
        check_workload(after)
    if args.limit_percent is not None and not math.isfinite(args.limit_percent):
        parser.error("limit must be finite")
    failed = False
    for client, size, metric, old, new, delta in compare(before, after):
        print(
            f"{client:12} {size:8} {metric:20} {old:12.1f} {new:12.1f} {delta:+7.1f}%"
        )
        limit = BUDGETS[metric] if args.budget else args.limit_percent
        if limit is not None and new > old * (1 + limit / 100):
            print(
                "  control drift"
                if client in CONTROLS
                else "  regression budget exceeded"
            )
            failed = True
    raise SystemExit(int(failed))
