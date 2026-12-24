"""Generate Linux LLD symbol orders from local client and transport runs."""

import argparse
import re
import select
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from run import prepare


def symbol_key(name):
    return re.sub(r"\.llvm\.\d+$", "", name)


def ordered_symbols(trace, listing):
    symbols = {}
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1] in ("T", "t"):
            name = fields[2]
            symbols.setdefault(symbol_key(name), []).append(name)
    return list(
        dict.fromkeys(
            name for observed in trace for name in symbols.get(symbol_key(observed), ())
        )
    )


def trace_client(command, environment, directory):
    profile = directory / "callgrind.out"
    subprocess.run(
        [
            "valgrind",
            "--tool=callgrind",
            "--demangle=no",
            f"--callgrind-out-file={profile}",
            *command,
        ],
        env=environment,
        stdout=subprocess.DEVNULL,
        timeout=180,
        check=True,
    )
    return re.findall(
        r"^c?fn=\(\d+\) (.+)$", profile.read_text(errors="replace"), re.MULTILINE
    )


@contextmanager
def peer(command):
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as server:
        try:
            if not select.select([server.stdout], [], [], 15)[0]:
                raise TimeoutError("loopback peer did not start")
            yield server.stdout.readline().strip()
        finally:
            if server.poll() is None:
                server.terminate()


def train(directory, release):
    env, clients = prepare(directory, release)
    transport = release / "examples/benchmark-transport"
    shared = []
    for protocol in ("h2", "h3"):
        root = directory / f"{protocol}.der"
        with peer([transport, "--peer", protocol, root]) as port:
            shared.extend(
                trace_client(
                    [transport, "--client", protocol, root, str(int(port)), "8"],
                    env,
                    directory,
                )
            )

    traces = {name: shared.copy() for name in ("rust", "go", "python", "node")}
    clients["node"].insert(1, "--jitless")
    for size in (256, 1048576):
        for name in ("rust", "go", "node", "python", "async"):
            with peer([directory / "peer"]) as host:
                if not host.startswith("127.0.0.1:"):
                    raise RuntimeError("expected a loopback peer")
                command = [
                    *clients[name],
                    f"http://{host}/{size}",
                    str(size),
                    "16" if size == 256 else "2",
                ]
                # Go's asynchronous preemption signals interfere with Valgrind.
                environment = (
                    dict(env, GODEBUG="asyncpreemptoff=1", GOMAXPROCS="1")
                    if name == "go"
                    else env
                )
                traces["python" if name == "async" else name].extend(
                    trace_client(command, environment, directory)
                )
    return traces


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, default=Path("target/release"))
    parser.add_argument("--output", type=Path, default=Path("target/layout"))
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("training requires Linux")
    release = args.release.resolve()
    binaries = {
        "rust": release / "examples/benchmark-client",
        "go": release / "libphantom_go.so",
        "node": release / "libphantom_node.so",
        "python": release / "lib_native.so",
    }
    with tempfile.TemporaryDirectory() as temp:
        traces = train(Path(temp), release)
    args.output.mkdir(parents=True, exist_ok=True)
    for name, binary in binaries.items():
        listing = subprocess.check_output(["nm", "--defined-only", binary], text=True)
        symbols = ordered_symbols(traces[name], listing)
        if not symbols:
            raise RuntimeError(f"no matching text symbols in {binary}")
        (args.output / f"{name}.order").write_text("\n".join(symbols) + "\n")
        print(f"{name} {len(symbols)} symbols")


if __name__ == "__main__":
    main()
