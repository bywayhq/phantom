# Maintain the Python binding

`phantom_http` provides Python calling conventions and owns Python object
lifetimes. The PyO3 adapter translates those objects into Rust values and owns
the transition into Tokio. Phantom's Rust client owns transport, protocol policy
and wire behavior. Use the core's existing validation and policy when exposing
a feature.

## Module layout

- `python/phantom_http/__init__.py` defines the import surface. Keep stable names
  at the package root and list them in `__all__`. Preserve the class module path
  when moving an existing type because annotations and pickles can depend on it.
- Keep private Python modules named for what they own. Group a workflow's
  validation and translation together. Extract a module when it can own a
  distinct job such as request preparation, response reading or profile loading.
- Put the docstring and imports first, followed by module types and constants.
  Keep related fields, methods and steps together in execution order or public
  workflow order. Use docstrings for caller-facing contracts and comments for
  ordering, ownership or wire invariants that the code alone cannot explain.
- `src/` owns the private native extension. Keep PyO3 signatures at the entry
  points. The request bridge takes one named request record, typed in
  `_native.pyi` and extracted into a Rust request input. Keep both definitions
  aligned when adding a field. For buffered requests without options, Rust
  constructs the same record from the method and URL. Plain synchronous calls
  drive the request on the calling thread with the GIL released. Calls from
  a Tokio context use a worker. Hooks and uploads still use the
  private asyncio loop. Preparation and dispatch stay in
  `src/client/request.rs`.
- `tests/` exercises the installed package. Use facade tests for Python argument
  conversion and exception precedence, and loopback integration tests for
  behavior involving the runtime, sockets or wire ordering.

This follows Python's import, naming and public-interface conventions and
Maturin's mixed Python/Rust layout. [PEP 8](https://peps.python.org/pep-0008/),
[Maturin project layout](https://www.maturin.rs/project_layout.html)

## Lifecycle and performance

`Client` creates its private event loop on demand for streaming, callbacks and
shutdown. Plain buffered requests can finish without creating it. Keep
sync and async options aligned and test both where their callback or cleanup
rules differ. Both clients use the same session-transfer code. Async calls run
native transfer work off the event loop after preparing caller-supplied routes. `AsyncClient` reuses the Rust client and connection pools. Response
objects own unread bodies, and stream contexts release them on exit. Keep
upload demand, callback deadlines and cancellation connected to the same request.

Cross into Python for caller data and callbacks. Do bounded parsing outside the
interpreter lock when the input's ownership permits it. Check whether a byte copy
protects ownership across an await or only repeats an earlier copy before changing
it. Benchmark time spent holding the interpreter lock during client construction
and the allocations for `bytes` uploads first. Measure request-head latency,
streaming throughput, peak retained memory and
allocations against the same Rust transport and a local peer before changing the
runtime or buffer representation. Include concurrent requests, early responses
to uploads and cancelling reads in the measurement.

PyO3, Maturin and the existing Python 3.10 stable-ABI wheel are the current
delivery path. Thread-sharing for `Client`, another async runtime, free-threaded
CPython and subinterpreters each need lifecycle and packaging qualification.
[PyO3 distribution guide](https://pyo3.rs/v0.29.0/building-and-distribution.html),
[CPython free-threaded extensions](https://docs.python.org/3/howto/free-threading-extensions.html)

## Public workflow and Rust coverage

Use `Client` and `AsyncClient` with their matching context managers. Preserve the
head-first request contract and explicit body limits. Both clients offer
`request_buffered()` for bounded collection. It returns an immutable snapshot
after the live response releases its body. Useful precedents for request
preparation, client defaults and streamed iteration are HTTPX's `build_request`/`send` and Requests' prepared request and
session workflows. Carry over the calling conventions while preserving Phantom's
ordered duplicate headers, sensitive flags and routing and protocol choices.
[HTTPX clients](https://www.python-httpx.org/advanced/clients/),
[HTTPX async streams](https://www.python-httpx.org/async/#streaming-responses),
[Requests advanced usage](https://requests.readthedocs.io/en/latest/user/advanced/)

Track the Rust capability through native configuration, Python typing, both
client styles where applicable, and an observable integration test. A Python
interface can provide the same capability with a different shape, such as
`params=` for ordered query pairs or Python JSON over a bounded response read.

| Capability | Python coverage and next work |
| --- | --- |
| Requests and routing | HTTP, WebSocket and EventSource share typed HTTP, SOCKS and CONNECT-UDP routes where the selected protocol supports them. Clients can opt into immutable environment proxy snapshots. HTTP also supports explicit HTTP/3 alternatives. |
| DNS and HTTP/3 discovery | Encrypted DNS supports origin and learned Alt-Svc destination HTTPS-record discovery. A checkpoint namespace enables transfer of completed answers. Custom address resolvers, host overrides, address-cache settings, Alt-Svc racing and HTTP/3 early-data controls are available. |
| Request construction | Ordered headers, common body encodings, request contexts, prepared templates, strict slot filling and reusable prepared requests are available. Ordinary requests also support inherited header-hook suppression and bounded HTTP/1.1 import. |
| Body transfer | Prepared and streamed bodies, multipart, transfer budgets, and static or producer-supplied trailers are available. Streaming producers can opt into bounded replay through the core request policy. |
| Response consumption | Bounded byte, text and JSON readers, charset-aware text and line iteration, ordered headers and trailers, and Link parsing are available. Python applications can apply their own XML decoder to bounded bytes. |
| Session and tuning | Cookie jar limits, sharing, snapshots, storage, pool capacities, and HTTP/1 write strategy are available. TLS key logging and qlog use explicit transport diagnostics settings. |
| Profiles and WebSocket | Catalog profiles expose layer evidence and request context availability. Sparse declarations, capture import, complete profile documents and offline bundles are available. WebSockets support ordered compression offers and negotiated settings. |
| Caller-owned networking | Async clients can install or fork with a custom TCP connector for direct HTTP/1.1, HTTP/2 and ALPN. Tokio drives bounded read and write operations on streams owned by the Python event loop. The async client waits for connector cleanup during shutdown. |

The Rust [HTTP client](../../crates/phantom/src/client.rs),
[request builder](../../crates/phantom/src/request.rs), and
[route types](../../crates/phantom/src/route.rs) define transport semantics.

## Caller-owned TCP streams

Each native client binds its connector to the first event loop that opens a
request, WebSocket or EventSource. A fork owns independent callback admission
and connection lifetimes. The Rust stream adapter holds at most one read and
one write operation per stream, with a 64 KiB limit per operation.
The write operation completes after Python stream backpressure permits progress.

The callback adapter cancels pending work on its owning loop when Tokio drops
an operation. A callback may return a stream after cancellation. The adapter
takes ownership and closes that stream before client shutdown settles.
A full close waits for cancelled I/O to unwind. The owning loop must stay alive
through shutdown. Core route checks, TLS verification and pooling still apply.

## Verify changes

Run Ruff checks and formatting for `bindings/python`. When the native adapter
changes, run `cargo fmt --check` and Clippy for `phantom-python` with all its
targets. From the repository root, the binding check builds a wheel, installs it
in a clean environment and runs the binding tests, including strict typing
fixtures and the independent HTTP/3 peer.

```sh
scripts/dev/with-cargo-lock.sh uv run --no-project --python 3.10 \
  python scripts/dev/check_python_binding.py
```
