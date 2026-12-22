# Compare HTTP/1 client builds

Run from a clean checkout with Go 1.26, Node 24.24 and Python 3.12. Use the
same machine, runtime versions and Cargo features for both builds. Install
`psutil==7.2.2` and `typing-extensions==4.16.0` in the test environment.

```sh
scripts/dev/with-cargo-lock.sh cargo build --release --locked -p phantom-http -p phantom-go -p phantom-node -p phantom-python --lib --example benchmark-client
python scripts/performance/run.py > target/clients.jsonl
```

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

These results cover sequential plain HTTP/1.1. Run separate workloads before
drawing conclusions about TLS, multiplexing, streaming or browser fidelity.
