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
from pathlib import Path

import psutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EXE = ".exe" if os.name == "nt" else ""


def prepare(directory, release):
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
            cwd=ROOT / "bindings/go",
            check=True,
        )
    node = directory / "node"
    shutil.copytree(ROOT / "bindings/node/lib", node / "lib")
    shutil.copy(ROOT / "bindings/node/index.cjs", node)
    shutil.copy(library("phantom_node"), node / "phantom.node")
    module = directory / "phantom_http"
    shutil.copytree(
        ROOT / "bindings/python/python/phantom_http",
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
    args = parser.parse_args()
    if args.count < 1 or args.rounds < 1:
        parser.error("count and rounds must be positive")
    revision = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        environment, clients = prepare(directory, args.release.resolve())
        with subprocess.Popen(
            [directory / ("peer" + EXE)], stdout=subprocess.PIPE, text=True
        ) as peer:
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
                        command = [
                            *clients[name],
                            f"http://{host}/{size}",
                            str(size),
                            str(args.count + 10),
                        ]
                        row = measure(command, environment, args.count)
                        row.update(
                            revision=revision,
                            platform=platform.platform(),
                            client=name,
                            size=size,
                            run=run,
                        )
                        print(json.dumps(row), flush=True)
            finally:
                if peer.poll() is None:
                    peer.terminate()


if __name__ == "__main__":
    main()
