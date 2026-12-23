"""Compare verified HTTP/2 and HTTP/3 clients against a single-connection peer."""

import argparse
import json
import math
import os
import select
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import psutil


def measure(command):
    with subprocess.Popen(command, stdout=subprocess.PIPE) as child:
        process = psutil.Process(child.pid)
        peak = 0
        deadline = time.monotonic() + 45
        try:
            while True:
                peak = max(peak, process.memory_info().rss)
                try:
                    output, _ = child.communicate(timeout=0.002)
                    break
                except subprocess.TimeoutExpired:
                    if time.monotonic() >= deadline:
                        raise
        finally:
            if child.poll() is None:
                child.kill()
        if child.returncode:
            raise subprocess.CalledProcessError(child.returncode, command)
    return summarize(json.loads(output), peak)


def summarize(row, peak):
    samples = sorted(row["samples_ns"])
    metrics = [row["first_ns"], row["requests_per_second"], peak, *samples]
    if len(samples) != 256 or any(not math.isfinite(x) or x <= 0 for x in metrics):
        raise ValueError("incomplete transport workload")
    row.update(
        p50_ns=statistics.median(samples),
        p99_ns=samples[math.ceil(0.99 * len(samples)) - 1],
        sampled_peak_rss=peak,
    )
    return row


def run(args, binary, protocol, workers):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "root.der"
        command = [
            "taskset",
            "-c",
            str(args.peer_cpu),
            args.phantom,
            "--peer",
            protocol,
            root,
        ]
        with subprocess.Popen(command, stdout=subprocess.PIPE) as peer:
            try:
                if not select.select([peer.stdout], [], [], 10)[0]:
                    raise TimeoutError("peer did not bind")
                port = int(peer.stdout.readline())
                return measure(
                    [
                        "taskset",
                        "-c",
                        str(args.client_cpu),
                        binary,
                        "--client",
                        protocol,
                        root,
                        str(port),
                        str(workers),
                    ]
                )
            finally:
                if peer.poll() is None:
                    peer.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--phantom",
        type=Path,
        default=Path("target/release/examples/benchmark-transport"),
    )
    parser.add_argument(
        "--reqwest",
        type=Path,
        default=Path(__file__).parent
        / "competitors/transport/target/release/reqwest-transport",
    )
    parser.add_argument("--client-cpu", type=int, required=True)
    parser.add_argument("--peer-cpu", type=int, required=True)
    parser.add_argument("--rounds", type=int, default=7)
    args = parser.parse_args()
    cpus = [args.client_cpu, args.peer_cpu]
    if (
        args.rounds < 1
        or len(set(cpus)) != 2
        or not set(cpus) <= os.sched_getaffinity(0)
    ):
        parser.error("choose positive rounds and two distinct available CPUs")
    clients = [("phantom", args.phantom), ("reqwest", args.reqwest)]
    for index in range(args.rounds):
        for protocol in ("h2", "h3"):
            for workers in (1, 8, 32):
                for name, binary in clients:
                    row = run(args, binary, protocol, workers)
                    row.update(
                        client=name,
                        protocol=protocol,
                        workers=workers,
                        run=index,
                        affinity=cpus,
                    )
                    print(json.dumps(row), flush=True)
        clients.reverse()


if __name__ == "__main__":
    main()
