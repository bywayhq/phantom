# Compare HTTP client builds

Run from a clean checkout with Go 1.26, Node 24.24 and Python 3.12. Use the
same machine, runtime versions and Cargo features for both builds. Install
`psutil==7.2.2` and `typing-extensions==4.16.0` in the test environment.

```sh
PYO3_BUILD_EXTENSION_MODULE=1 scripts/dev/with-cargo-lock.sh cargo build --release --locked -p phantom-http -p phantom-go -p phantom-node -p phantom-python --lib --example benchmark-client --example benchmark-transport
python scripts/performance/run.py > target/clients.jsonl
```

Workspace release builds use ThinLTO and one codegen unit. To measure the
effect of these settings alone, build the same revision in a separate target
directory with `CARGO_PROFILE_RELEASE_LTO=false` and
`CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`. Applications consuming Phantom as a
Rust dependency choose these settings in their own workspace.

Use `--release PATH` for an alternate Cargo release directory. Save each
report before switching revisions. Compare the median of each round's
measurements with `python scripts/performance/compare.py before.jsonl after.jsonl`.
On a controlled host, `--limit-percent 5` makes any increase above 5% fail
the comparison. Hosted runner results are advisory.

Each round starts a fresh process per client and size. One client reuses
connections to a separate loopback server. Phantom uses Chrome 154 Windows.
The language controls use their default headers. Each timed GET includes
buffering and checking the full response. The first request and nine warmups
are excluded from warm latency. Use `--count 10000 --rounds 6` for longer
runs. Large bodies can generate substantial loopback traffic.

Times are nanoseconds. RSS samples include runtime and native memory, starting
at process launch. Polling every 2 ms can miss brief peaks. The CPU estimate
ends at the last sample. RSS does not measure allocation rate or establish a
leak. The scheduled report also records Go heap allocation and parallel
throughput with the Go test server in the measured process.

## Group frequently used code on Linux

This optional two-pass build uses Valgrind Callgrind, GNU nm and the LLD
linker on x86-64 Linux. It groups functions used by the clients on fewer
executable pages. It affects the three native libraries and the two Rust
benchmark binaries. Downstream Rust applications link their own executables.

Start with the unstripped release build above. Run from a checkout whose
absolute path contains no commas. Use the same compiler, features and source
for both builds. Choose a fresh target directory for the second build because
Cargo can reuse cached outputs when only the wrapper or order files change.

```sh
python scripts/performance/layout.py
PHANTOM_LAYOUT_DIR="$PWD/target/layout" \
RUSTC_WRAPPER="$PWD/scripts/performance/layout-rustc.sh" \
CARGO_TARGET_DIR="$PWD/target/ordered" PYO3_BUILD_EXTENSION_MODULE=1 \
  scripts/dev/with-cargo-lock.sh cargo build --release --locked \
  -p phantom-http -p phantom-go -p phantom-node -p phantom-python \
  --lib --example benchmark-client --example benchmark-transport
python scripts/performance/run.py --release target/ordered/release \
  --baseline . --baseline-report target/default.jsonl \
  --client-cpu 0 --peer-cpu 1 --count 600 --rounds 10 > target/ordered.jsonl
python scripts/performance/compare.py target/default.jsonl target/ordered.jsonl --budget
```

Training exercises small and large HTTP/1 responses and multiplexed Rust
HTTP/2 and HTTP/3 requests. Only training disables Node JIT and Go async
preemption. Benchmark the resulting binaries with normal runtime settings.
Regenerate the orders after code or toolchain changes. Compare measured RSS
on your workload because symbol matching and page residency can vary.

For a local Linux deployment with glibc 2.36 or newer, add
`PHANTOM_PACK_RELOCATIONS=1` to the second build's environment to pack
relative relocations into a smaller table. Use a fresh target directory.
Check for `GLIBC_ABI_DT_RELR` with `readelf -V` on each resulting binary.
Leave this option unset for portable packages or older deployment targets.

## Linux qualification

Build both checkouts with the command above. On a quiet Linux machine, pick
two available CPUs. The following example alternates builds within each round
and pins the client and peer to different CPUs.

```sh
python scripts/performance/run.py --baseline ../reference --baseline-report target/before.jsonl \
  --client-cpu 0 --peer-cpu 1 --rounds 7 --count 400 > target/after.jsonl
python scripts/performance/compare.py target/{before,after}.jsonl --budget
```

The check requires all eight clients, all three sizes, at least five rounds
and 400 warm samples per case. It fails above 10% growth in median latency
or sampled peak RSS, 15% in p95 or 35% in p99. A control failure signals
host drift. Investigate before attributing a change to Phantom. Supply the
optional `baseline` ref to the benchmark workflow for the same check in CI.
The reference must include the benchmark client and compatible bindings.

## TLS and multiplexing

Run `target/release/examples/benchmark-transport` to measure the first
verified HTTPS request and 256 subsequent 16 KiB reads with 1, 8 and 32
workers. The HTTP/2 and HTTP/3 peers each accept one connection per case.
A second connection cannot satisfy a request. Both endpoints share a Tokio
thread, so throughput includes peer work. These timings are reported
separately from the HTTP/1 budgets.

### Compare verified transports with reqwest

On Linux, build the Phantom example above, then run the following from the
workspace root. The standalone competitor uses reqwest's experimental HTTP/3
support. Its build flag applies only to that command.

```sh
RUSTFLAGS="--cfg reqwest_unstable" scripts/dev/with-cargo-lock.sh cargo build --release --locked --manifest-path scripts/performance/competitors/transport/Cargo.toml
python scripts/performance/transport.py --client-cpu 2 --peer-cpu 3 --rounds 7 > target/transports.jsonl
```

Choose two available CPUs. For each client, protocol and worker count, a
fresh loopback peer accepts one connection. The client verifies the peer
using its temporary root, then checks the version, status and all 16 KiB of
every response. Client order reverses each round. The first request includes
connection establishment and excludes client construction. The remaining
256 requests supply warm latency and throughput. The driver samples client
RSS in bytes every 2 ms, excluding the peer. These results use separate
processes and cannot be compared directly with the single-thread run above.

## External clients

For Linux comparisons, install the additional clients in the benchmark
environment. Use the same build and CPU choices as the paired check.

```sh
python -m pip install aiohttp==3.14.5
npm ci --ignore-scripts --prefix scripts/performance/competitors
scripts/dev/with-cargo-lock.sh cargo build --release --locked --manifest-path scripts/performance/competitors/reqwest/Cargo.toml
python scripts/performance/run.py --competitors --client-cpu 0 --peer-cpu 1 --count 400 --rounds 5 > target/competitors.jsonl
```

This separate run adds reqwest, fasthttp, Undici and aiohttp. The additional
`node-reuse` row measures Phantom with a single preallocated destination for
`bytesInto()`. Compare the default `node` row for fresh buffers. All clients
reuse a connection-capable client, buffer each response and check its status
and length. Library defaults differ in headers and features. Treat this as
an HTTP/1 comparison only. Record the host load, OS and runtime versions.
When running a Git archive without a checkout, write the output of
`git get-tar-commit-id` for that archive to `REVISION` in its root.
