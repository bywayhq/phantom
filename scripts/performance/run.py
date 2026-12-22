"""Measure complete responses from one loopback peer in fresh client processes."""

import argparse
import json
import math
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import psutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EXE = ".exe" if os.name == "nt" else ""


def revision(root):
    if not (root / ".git").exists() and (root / "REVISION").is_file():
        archived = (root / "REVISION").read_text(encoding="ascii").strip()
        if len(archived) != 40 or any(c not in "0123456789abcdef" for c in archived):
            raise ValueError("invalid archive revision")
        return archived
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()


def competitors(directory):
    base = HERE / "competitors"
    fast = directory / "fasthttp"
    subprocess.run(
        ["go", "build", "-mod=readonly", "-buildvcs=false", "-o", fast, "."],
        cwd=base / "fasthttp",
        check=True,
    )
    return {
        "fasthttp": [fast],
        "reqwest": [base / "reqwest/target/release/reqwest-client"],
        "undici": ["node", base / "undici.cjs"],
        "aiohttp": [sys.executable, base / "aiohttp_client.py"],
    }


def prepare(directory, release, source_root=ROOT):
    prefix, suffix = {
        "win32": ("", ".dll"),
        "linux": ("lib", ".so"),
        "darwin": ("lib", ".dylib"),
    }[sys.platform]

    def library(name):
        return release / f"{prefix}{name}{suffix}"

    for source in ("peer", "client", "nethttp"):
        main = directory / (source + ".go")
        shutil.copy(HERE / source / "main.go", main)
        sources = [main]
        if source != "peer":
            clock = "clock_windows.go" if EXE else "clock.go"
            sources.append(shutil.copy(HERE / "client" / clock, directory))
        subprocess.run(
            ["go", "build", "-o", directory / (source + EXE), *sources],
            cwd=source_root / "bindings/go",
            check=True,
        )
    node = directory / "node"
    shutil.copytree(source_root / "bindings/node/lib", node / "lib")
    shutil.copy(source_root / "bindings/node/index.cjs", node)
    shutil.copy(library("phantom_node"), node / "phantom.node")
    module = directory / "phantom_http"
    shutil.copytree(
        source_root / "bindings/python/python/phantom_http",
        module,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyd", "*.so"),
    )
    shutil.copy(library("_native"), module / ("_native.pyd" if EXE else "_native.so"))
    environment = dict(
        os.environ,
        PYTHONPATH=str(directory),
        PHANTOM_NODE=str(node / "index.cjs"),
        PHANTOM_GO_LIBRARY=str(library("phantom_go")),
    )
    return environment, {
        "net/http": [directory / ("nethttp" + EXE)],
        "node:http": ["node", HERE / "http.cjs"],
        "http.client": [sys.executable, HERE / "stdlib_client.py"],
        "rust": [release / "examples" / ("benchmark-client" + EXE)],
        "go": [directory / ("client" + EXE)],
        "node": ["node", HERE / "client.cjs"],
        "python": [sys.executable, HERE / "client.py", "sync"],
        "async": [sys.executable, HERE / "client.py", "async"],
    }


def measure(command, environment, count):
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen(command, env=environment, stdout=output) as child:
            process = psutil.Process(child.pid)
            peak = 0
            rss = []
            cpu_seconds = 0.0
            deadline = time.monotonic() + 180
            while child.poll() is None:
                if time.monotonic() >= deadline:
                    child.kill()
                    raise TimeoutError(command)
                try:
                    memory = process.memory_info()
                    cpu = process.cpu_times()
                except psutil.NoSuchProcess:
                    break
                peak = max(peak, memory.rss)
                rss.append(memory.rss)
                cpu_seconds = cpu.user + cpu.system
                time.sleep(0.002)
            if child.wait():
                raise subprocess.CalledProcessError(child.returncode, command)
        output.seek(0)
        samples = [int(line) for line in output]
    if len(samples) != count + 10 or not peak or any(t <= 0 for t in samples):
        raise ValueError(f"incomplete run or insufficient timer resolution: {command}")
    warm = sorted(samples[10:])
    return {
        "first_ns": samples[0],
        "mean_ns": statistics.mean(warm),
        "p50_ns": statistics.median(warm),
        "p95_ns": warm[math.ceil(0.95 * count) - 1],
        "p99_ns": warm[math.ceil(0.99 * count) - 1],
        "sampled_peak_rss": peak,
        "sampled_cpu_seconds": cpu_seconds,
        "rss_samples": rss,
        "samples_ns": samples,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, default=ROOT / "target/release")
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument(
        "--baseline", type=Path, help="second checkout with a target/release build"
    )
    parser.add_argument("--baseline-report", type=Path)
    parser.add_argument("--client-cpu", type=int)
    parser.add_argument("--peer-cpu", type=int)
    parser.add_argument(
        "--competitors", action="store_true", help="include four external Linux clients"
    )
    args = parser.parse_args()
    if args.competitors and (sys.platform != "linux" or args.baseline):
        parser.error("use --competitors on Linux in a separate run without --baseline")
    pinned = args.client_cpu is not None or args.peer_cpu is not None
    if pinned and (
        sys.platform != "linux"
        or args.client_cpu == args.peer_cpu
        or not {args.client_cpu, args.peer_cpu} <= os.sched_getaffinity(0)
    ):
        parser.error("select two distinct available Linux CPUs")
    if args.count < 1 or args.rounds < 1:
        parser.error("count and rounds must be positive")
    if bool(args.baseline) != bool(args.baseline_report):
        parser.error("supply both --baseline and --baseline-report")

    with ExitStack() as stack:
        temp = stack.enter_context(tempfile.TemporaryDirectory())
        directory = Path(temp)
        environment, clients = prepare(directory, args.release.resolve())
        if args.competitors:
            clients.update(competitors(directory))
            clients["node-reuse"] = [*clients["node"], "--reuse"]
        builds = [(revision(ROOT), environment, clients, sys.stdout)]
        if args.baseline:
            root = args.baseline.resolve()
            reference = directory / "reference"
            reference.mkdir()
            env, commands = prepare(reference, root / "target/release", root)
            output = stack.enter_context(
                args.baseline_report.open("w", encoding="utf-8")
            )
            builds.append((revision(root), env, commands, output))
        peer_command = [directory / ("peer" + EXE)]
        if pinned:
            peer_command = ["taskset", "-c", str(args.peer_cpu), *peer_command]
        with subprocess.Popen(peer_command, stdout=subprocess.PIPE, text=True) as peer:
            try:
                host = peer.stdout.readline().strip()
                if not host.startswith("127.0.0.1:"):
                    raise RuntimeError("loopback peer did not start")
                for run in range(args.rounds):
                    jobs = [
                        (name, n) for name in clients for n in (256, 65536, 1048576)
                    ]
                    random.Random(run).shuffle(jobs)
                    for name, size in jobs:
                        for commit, env, commands, output in (
                            builds if run % 2 == 0 else reversed(builds)
                        ):
                            command = [
                                *commands[name],
                                f"http://{host}/{size}",
                                str(size),
                                str(args.count + 10),
                            ]
                            if pinned:
                                command = [
                                    "taskset",
                                    "-c",
                                    str(args.client_cpu),
                                    *command,
                                ]
                            row = measure(command, env, args.count)
                            row.update(
                                revision=commit,
                                affinity=[args.client_cpu, args.peer_cpu],
                                platform=platform.platform(),
                                client=name,
                                size=size,
                                run=run,
                            )
                            print(json.dumps(row), file=output, flush=True)
            finally:
                if peer.poll() is None:
                    peer.terminate()


if __name__ == "__main__":
    main()
