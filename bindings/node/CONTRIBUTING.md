# Contributing to the Node binding

## Source layout

- `index.cjs` is the CommonJS public entry point. `index.mjs` exposes named
  exports from that same module so both entry points share class identities
  and native handles. The matching declaration entry points share `index.d.ts`.
- `lib/` owns the Node interface and JavaScript lifecycle. Use lowercase
  kebab-case filenames named for their domain. Keep related code in one
  module. Add a directory when several modules share a domain and change
  together. Keep the native loader and private addon types internal.
- `src/ffi.rs` and `src/ffi/` own Node-API registration and conversion.
  The rest of `src/` translates binding operations into Phantom calls and
  owns native lifetimes. HTTP behavior belongs in the Rust core.
- `tests/` exercises public behavior with native doubles and real loopback
  peers. Keep source and packed consumer coverage together when a change
  touches exports, filenames, or declarations.

Put built-in imports first, then local imports, type declarations, module
constants, implementation, and exports. Put optional default exports last.
Group statements around an operation, such as validating inputs, taking
ownership of a handle, or releasing resources. Use JSDoc for types and public
contracts. Use implementation comments for invariants that the code cannot
express, such as callback lifetime and cleanup order.

## Ownership and lifecycle

Keep client option translation separate from creating or registering a
native client. Make cancellation, admission, completion, and release the
responsibility of the module that holds the corresponding resource.
Preserve ordered byte fields across the JavaScript and native calls.
Keep response reads pull-driven and upload queues bounded.

HTTP, EventSource, WebSocket, and session restoration share route field
validation in `lib/route.cjs`. The callback pump dispatches header edits,
redirect decisions, and logical request hooks. The client tracks HTTP and
EventSource pumps through private registration so shutdown can wait for
callbacks to exit.

Checkpoint workers hold a client admission slot through CPU work and restore
registration. Native shutdown drains those slots. A closed client can
still serve as a checkpoint source or restore template.

Caller DNS uses an unrefed Node-API notification to wake the facade when
the bounded native mailbox can be read. Keep the notification bounded as
well. Test natural process and Worker exit with an idle resolver, and
Worker termination while a lookup is active.

Exercise deadline, cancellation, re-entrancy, and shutdown before sharing
mailbox setup across request types.

## Rust capability coverage

Node already exposes HTTP/1.1, HTTP/2, HTTP/3, ordered fields, retries,
redirects, SSE, WebSocket, custom DNS, TLS configuration, session state, and
request diagnostics. Use Node conventions for promises, `AbortSignal`, async
iteration, `stream.pipeline`, and resource disposal.

| Area | Work to qualify |
| --- | --- |
| Routing | HTTP, EventSource, and WebSocket support direct and proxy overrides. Review environment proxy configuration and caller-owned TCP as separate capabilities. |
| Discovery | Explicit or OS-configured nameservers support address caching and HTTPS-record discovery. Assess Alt-Svc policy, HTTPS-record checkpoint identity, and HTTP/3 early data with protocol-specific tests. |
| Request shaping | Cover reusable prepared templates and constrained slots. Treat replayable streaming uploads and dynamic upload trailers as separate ownership contracts. |
| State and WebSocket | Evaluate cookie-jar limits and shared jar ownership, then advanced WebSocket compression policy and negotiation metadata. |
| Diagnostics | Compare the existing request timeline with advanced core diagnostics and decide which ones have a Node consumer workflow. |

For each capability, identify the Rust contract, the Node call shape, and
observable examples. Use loopback parity tests for ordered fields, retries,
redirects, cancellation, reuse, and error codes. Compile both module modes.
Record when an existing Node primitive covers a Rust workflow.

## Verification

Run `npm --prefix bindings/node run check-types` and the affected Node tests.
Add type checking to modules as they change. For native changes, run
`scripts/dev/with-cargo-lock.sh bash scripts/dev/check-node-binding.sh`.
That check builds the loopback TLS peer used to verify ECH acceptance.
When moving a file, update the explicit source list in
[`node_artifact.py`](../../scripts/release/node_artifact.py) and test clean
installs on the supported hosts and Node versions. Use the
[package workflow](../../.github/workflows/node-packages.yml) for that matrix.

Measure small-request overhead, event-loop delay, and slow-consumer
throughput before changing chunk sizes, copy behavior, or the native
runtime. Include the operating system and libc in any Linux package
compatibility claim.
