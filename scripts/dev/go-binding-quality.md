# Go binding quality and Rust feature coverage

This review uses Phantom 0.7.0 at `6c124661e`. It covers the public Go module,
the Rust adapter that ships with it, and user-facing capabilities of Rust's
`phantom-http` crate. The Rust crate's own transport building blocks and Cargo
feature layout are outside the public Go surface.

## Package and file conventions

- Keep `github.com/bywayhq/phantom/bindings/go` as the module path and
  `phantom` as the package name. Name files for the capability they own.
  Group related files in a private package when they hide a complete job
  behind a small interface, as `internal/native` does for dynamic calls.
  [Go module layout](https://go.dev/doc/modules/layout),
  [package names](https://go.dev/blog/package-names).
- Start with the package clause and imports after any required build tags or
  package documentation. Let `gofmt` order imports within groups. Put related
  imports in standard library and external groups. Keep types, their constants,
  constructors, and methods together in the order that helps a reader follow
  the workflow. Go exports by identifier capitalization and has no default
  export. Preserve OS and architecture suffixes and adjacent `_test.go` files.
  [Effective Go](https://go.dev/doc/effective_go#formatting),
  [build constraints](https://pkg.go.dev/go/build#hdr-Build_Constraints).
- Use direct names and keyed literals for wire descriptors. Group validation,
  acquisition, submission, and cleanup in visible steps. Document exported
  behavior, especially zero values, ownership, and concurrency. Private
  comments should explain constraints the code cannot convey, such as why a
  cancelled operation keeps custody until a callback returns.
  [Go doc comments](https://go.dev/doc/comment),
  [Go code review comments](https://go.dev/wiki/CodeReviewComments).

At 0.7.0, the root package had 45 production Go files and 85 test files.
The cleanup gives each workflow an obvious owner. `config.go` defines the
public configuration, `config_wire.go` validates and encodes it, and
`client.go` owns construction and resource acquisition. `native_commands.go`
owns command dispatch and synchronous control. `completion.go` registers
pending operations and delivers completion or cancellation. `request.go`
owns request policy and the handoff of uploads and response bodies.
`request_abi.go` checks native capabilities, assembles request descriptors,
and submits to the native entry point for each request shape. `response.go`
defines the response, and `body.go` owns its lifetime.
[Config encoding](../../bindings/go/config_wire.go),
[client construction](../../bindings/go/client.go),
[native commands](../../bindings/go/native_commands.go),
[completion pump](../../bindings/go/completion.go),
[request submission](../../bindings/go/request_abi.go),
[response](../../bindings/go/response.go).

`proxy_route.go` validates shared proxy options, resolves the client
certificate handle, and selects the required native capabilities. Config,
request and stream openings, and both session receiving paths use this step.
Each caller owns its descriptor and keeps the borrowed data alive through
submission. [Proxy route preparation](../../bindings/go/proxy_route.go).

## Public API

Start with `NewBrowser` for a catalog profile and `New(Config)` for explicit
setup. Keep a concrete reusable `*Client`, context-first `Do`, ordered byte
headers, typed errors, and a response body usable with `io.Copy`. Add named
options and focused entry points where they reduce a demonstrated caller
burden. Document context and protocol inheritance at the point of use. A
one-shot upload transfers close responsibility to Phantom. Callers keep a
request context active through response EOF or close.
[Go context](https://pkg.go.dev/context), [Go io](https://pkg.go.dev/io),
[Go errors](https://pkg.go.dev/errors),
[Phantom examples](../../bindings/go/example_test.go).

The browser shortcut currently takes only a selector. Using the recipe's
default context with custom settings goes through `NewBrowserProfile`,
`New(Config)`, and closing the profile. Evaluate a direct path for this
workflow when designing the additional routing options. Define precedence
between named profiles, owned profiles, and explicit context overrides.
[Client construction](../../bindings/go/client.go),
[Go profiles](../../bindings/go/profile.go).

A standard-library transport is a distinct integration. Curl-go demonstrates
an optional ordered-header channel alongside its `RoundTripper`. Go's
`http.Header` map carries repeated values per name. It lacks cross-name
ordering and sensitivity metadata, and its usual methods canonicalize
names. A Phantom adapter would
also need a single-transaction submission path so `http.Client` can manage
redirects and cookies. Scope an adapter when a consumer needs it, with tests
for Host, length, replay, trailers, cancellation, and early close. Include
any new public subpackage in both archive and module-proxy verification.
[Go RoundTripper](https://pkg.go.dev/net/http#RoundTripper),
[curl-go](https://pkg.go.dev/github.com/blat-ai/curl-go),
[archive inventory](../../scripts/release/go_artifact.py).

## Native bridge

Keep the existing Rust cdylib, `purego`, versioned native archives, and
`CGO_ENABLED=0` consumer builds. The adapter already uses typed descriptors
for requests and streaming operations, JSON for control commands, and
handles for async ownership. Go can compile for the loader's Linux and
Darwin amd64 and arm64 rows and Windows amd64. Published 0.7.0 archives cover
Linux amd64 GNU, macOS arm64, and Windows amd64 MSVC.
[Pinned purego](https://pkg.go.dev/github.com/ebitengine/purego@v0.11.2),
[loader](../../bindings/go/internal/native/loader_supported.go),
[release matrix](../../.github/workflows/go-artifacts.yml),
[0.7.0 Go release](https://github.com/bywayhq/phantom/releases/tag/bindings/go/v0.7.0).

The Go and Rust layout tests pin size, alignment, and all field offsets
for the 11 records used by ordinary requests and completions. This catches
equal-sized field swaps. Rust function-pointer checks also pin the six
required C-call signatures. The archive verifier requires a Go smoke test
that loads the paired library, resolves all six symbols, and exercises the
three hot calls with inputs that are rejected before I/O.
[Go layout test](../../bindings/go/internal/native/abi_test.go),
[Rust layout and hot signatures](../../bindings/go/native/src/ffi/hot.rs),
[packaged symbol test](../../bindings/go/native_abi_test.go),
[archive verifier](../../scripts/release/go_artifact.py).

Keep borrowed owners live through the call. Preserve synchronous borrowing,
native copies before async work, panic containment, and the existing
ABI/package identity and capability checks. Optional feature descriptors
can get equivalent checks as their interfaces change.
[private header](../../bindings/go/native.h).

Start with drift checks. Pilot deterministic generation on one descriptor
if it would remove duplicated declarations. cbindgen can derive the C
header from Rust. Go layouts still need their own generation or
verification. cgo would add a consumer compiler requirement and require
accounting for nested Go pointers in request descriptors. A shared ABI for
Go, Python, and Node would require separate evidence that it reduces
maintenance beyond the Rust core they already share.
[cbindgen](https://github.com/mozilla/cbindgen),
[cgo pointer rules](https://pkg.go.dev/cmd/cgo#hdr-Passing_pointers),
[Go generation](https://go.dev/blog/generate).

Use the existing completed-request benchmarks for small, 64 KiB, and 1 MiB
bodies, both serially and with 32 workers. Compare the same native build
and host settings when changing allocations, copies, or dispatch. On the
Windows review host, the released DLL completed the small serial benchmark
in 257–279 μs/op at 73 allocs/op. This measurement includes the local HTTP/1
peer, request submission, and body reads.
[Go benchmarks](../../bindings/go/client_benchmark_test.go).

## Capability coverage

Go already supports HTTP/1–3 and negotiation, ordered headers and trailers,
streaming and prepared bodies, retries and redirect callbacks, SSE and
EventSource, WebSockets, custom and encrypted DNS, caller TCP, mTLS and
pins, diagnostics, and session sharing and storage. `Do` and `Events` can
select a protocol or route and skip inherited header hooks per request.
Every remaining gap needs a Go workflow, a Rust mapping, and a test through
the public Go interface.

| Priority | Capability | Acceptance |
| --- | --- | --- |
| 2 | Go projects direct, HTTP(S) Basic and Digest, SOCKS and CONNECT-UDP routes, classic CONNECT header templates, speculative CONNECT, and HTTPS proxy mTLS. Rust also exposes opt-in environment proxies. | Scope each route feature separately. Verify controlled peers, separate origin and proxy trust, credential scope, pooling, and cancellation. [Rust routes](../../crates/phantom/src/route.rs), [Go native client](../../bindings/go/native/src/client.rs). |
| 2 | Go projects address DoH and DoT, caller DNS, and sequential Alt-Svc state. Rust also exposes HTTPS records and ECH, HTTPS-record checkpoint identity, alternate racing and pinned alternatives, and runtime HTTP/3 early-data controls. | Qualify each mode for authority, trust and expiry. Observe the winning path, and verify redirect, replay and checkpoint policy. [Rust client](../../crates/phantom/src/client.rs), [Go network options](../../bindings/go/network.go). |
| 2 | Go can send static trailers, a replayable byte or prepared body, or a one-shot stream. Rust also supports producer-supplied terminal trailers and bounded replay capture. | Verify framing and order for all supported protocols, exact and unknown lengths, replay overflow, early responses, cancellation, and single close. [Rust request](../../crates/phantom/src/request.rs), [Go request](../../bindings/go/request.go). |
| 3 | Go has sparse custom profiles and compact imports. Rust also has reusable request templates with slots, raw HTTP/1 import, offline fingerprint bundles with provenance, and per-layer catalog evidence selection. | Verify ordered edits, missing slots, invalid framing, portable round trips, and submitted requests through controlled peers. [Rust request](../../crates/phantom/src/request.rs), [Go profiles](../../bindings/go/profile.go), [Rust catalog](../../crates/phantom-profile/src/catalog.rs). |
| 3 | Go can clone or share session state through forks. Rust additionally exposes configurable cookie jars and hint capacity, fork-time TCP opener replacement, HTTP/1 write strategy, and richer error facts. | Prioritize by caller workflow, preserve explicit state scope and error identity, and test independent owners and concurrent use. [Rust client](../../crates/phantom/src/client.rs), [Go session sharing](../../bindings/go/session_sharing.go), [Go errors](../../bindings/go/error.go). |

Go's `encoding/json`, `net/url`, and `io` cover routine conveniences such as
encoding JSON and composing a request body. Ordered forms already have
`PrepareForm`. Keep Rust-only and optional diagnostic features explicit in
the inventory. Low-level transport constructors, invalid-certificate bypass,
TLS key logging, and qlog require a separate public API decision.

## HTTPS HTTP/2 proxies

The Go `ProxyProtocol` option uses Rust's `HttpProxy::with_http2_transport`
to select HTTP/2 on an explicit
`https://` proxy URI. `Request.Protocol` continues to select the protocol
for the request. The proxy protocol applies to client configuration, request
and stream overrides, and `SessionRoute` for checkpoint and ticket import.
Explicit selection uses a native capability check with the existing
descriptor layouts.

Loopback checks exercise plain HTTP forwarding, HTTPS CONNECT, independent
proxy and origin trust, Basic authentication on a reused connection, and ALPN
rejection. They also cover SSE cancellation, EventSource reconnects, and
cleartext H1 WebSockets over CONNECT. Checkpoint and ticket tests distinguish
HTTPS HTTP/1 and HTTP/2 routes at the same endpoint and observe outer TLS
resumption with the matching route. [Rust proxy](../../crates/phantom/src/route.rs),
[HTTP/2 proxy checks](../../crates/phantom/tests/proxies/proxy_h2.rs),
[Go proxy tests](../../bindings/go/https_h2_proxy_test.go),
[Go checkpoint tests](../../bindings/go/https_h2_proxy_session_test.go).

## CONNECT-UDP routes

`ConnectUDP` selects an HTTPS proxy URI template and an HTTP/1.1, HTTP/2, or
HTTP/3 outer transport. The route carries exact HTTP/3 to the destination.
Rust validates the template, selects the transport, and applies independent
proxy and origin trust and challenge-driven Basic credentials.

Go loopback tests use independent H2 and H3 proxy peers and an H3 origin. They
exercise H2 Basic replay, trust separation, route overrides, and EventSource
reconnects. H1 uses Go wire projection and the Rust CONNECT-UDP loopback
controls. The Go checkpoint test distinguishes changes to the URI template
and transport. A configured route provides a shared live CONNECT-UDP pool.
Separate per-request overrides create independent scopes. [Rust route](../../crates/phantom/src/route/connect_udp.rs),
[Rust proxy tests](../../crates/phantom/tests/http3/connect_udp.rs),
[Go proxy tests](../../bindings/go/connect_udp_test.go),
[Go checkpoint test](../../bindings/go/connect_udp_session_test.go).

## Digest proxy authentication

`ProxyDigestCredentials` selects challenge-driven Digest on explicit HTTP
and HTTPS proxies, including HTTPS HTTP/2 proxies. It uses Rust's SHA-2
policy by default and permits legacy MD5 with explicit opt-in. The option
applies to client defaults, requests, streams, and session receiving routes.

An independent Go peer verifies the Digest calculation for forwarding and
CONNECT, checks stale challenge retry and response proof, and verifies that
the authorization stays at the proxy. The Go suite also covers EventSource
reconnects, WebSocket tunnels, and TLS resumption over CONNECT after ticket
import or checkpoint restore. [Go proxy tests](../../bindings/go/proxy_digest_test.go),
[Go session test](../../bindings/go/proxy_digest_session_test.go),
[Rust proxy tests](../../crates/phantom/tests/proxies/digest_proxy.rs).

## Custom CONNECT headers

`ConnectHeaders` replaces the classic CONNECT field sequence on an explicit
HTTP or HTTPS proxy route. Literal fields preserve byte values, duplicates,
and sensitivity. A separate slot places the tunnel authority, and another
places generated proxy authorization when the route has credentials. A nil
list retains the profile's template. The same ordered sequence identifies
the route when importing tickets or restoring a checkpoint.

Go peers check HTTP/1.1 wire order and Basic challenge replay, HTTPS HTTP/2
overrides, and isolation from origin and forward-proxy requests. Tests also
exercise event streams, WebSocket openings, and TLS resumption with the
matching template. [Rust routes](../../crates/phantom/src/route.rs),
[Go CONNECT tests](../../bindings/go/connect_headers_test.go),
[Go session test](../../bindings/go/connect_headers_session_test.go).

## CONNECT tunnel strategies

`ConnectStrategy` selects sequential setup or opts in to sending the first
origin TLS write with CONNECT. Speculation requires HTTP/1.1 proxy transport
and a proxy that buffers those bytes. A speculative tunnel sends configured
Basic authorization on the first attempt. The strategy is part of the
receiving route for tickets and checkpoints. Go loopback peers observe
whether the ClientHello arrives before acceptance, verify that a rejection
ends the attempt, and exercise secure streams and TLS ticket resumption.
[Rust routes](../../crates/phantom/src/route.rs),
[Rust loopback tests](../../crates/phantom/tests/proxies/speculative_connect.rs),
[Go loopback tests](../../bindings/go/connect_strategy_test.go),
[Go stream and session tests](../../bindings/go/connect_strategy_routes_test.go).

## HTTPS proxy mTLS

`ProxyClientCertificate` uses the existing parsed certificate owner and
authenticates the outer TLS connection to an explicit HTTPS proxy over
HTTP/1.1 or HTTP/2. The route, HTTP/2 proxy pool, and TLS ticket policy bind
the certificate chain. Go loopback peers verify independent proxy and
origin identities, changes to the identity at one proxy endpoint, and
ticket import and restore with matching certificate content.
[Rust proxy route](../../crates/phantom/src/route.rs),
[Go proxy tests](../../bindings/go/proxy_client_certificate_test.go),
[Go stream and session tests](../../bindings/go/proxy_mtls_routes_test.go).

## Implementation sequence

1. The first pass adds a runnable external consumer example, corrects the
   WebSocket setup, documents protocol and resource ownership in `doc.go`
   and field comments, and moves config and response types to sibling files.
   The client configuration descriptor now uses keyed fields.
2. The second pass separates wire conversion from client construction,
   synchronous commands from completion handling, and Go request policy
   from descriptor assembly and submission. It preserves validation order
   and the upload, response, and callback cleanup paths.
3. The third pass pins the required ABI records and signatures and adds the
   packaged-library smoke test to archive qualification. The archive
   workflow runs this control for all three release targets. Consider
   generation if maintaining the checked declarations becomes costly.
4. The fourth pass adds protocol and route overrides to `Do` and `Events`.
   It reuses Rust's request selection and route validation through a versioned
   native entry point. Loopback tests cover client defaults, exact protocols,
   routing and callbacks.
5. The fifth pass brings `SkipClientHeaderHooks` to `Do` and `Events`. Go
   selects the inherited hooks before building the callback list. Loopback
   tests verify the request-local hooks, logical observers, and inheritance
   on subsequent requests.
6. The sixth pass exposes `ProxyHTTP2` for HTTPS routes and preserves the
   selected transport in checkpoint and ticket receiving routes.
7. The seventh pass exposes CONNECT-UDP on clients, requests, streams,
   WebSockets, and session receiving routes. The Go binding and archive
   checks run independent CONNECT-UDP peers.
8. The eighth pass exposes HTTP Digest proxy credentials on clients,
   requests, streams, and session receiving routes. An optional native
   capability preserves ordinary requests on older libraries.
9. The ninth pass exposes ordered CONNECT fields on clients, request and
   stream overrides, and session receiving routes.
10. The tenth pass exposes speculative CONNECT alongside the sequential
    default on clients, request and stream overrides, and session receiving
    routes.
11. The eleventh pass adds HTTPS proxy client certificates in Rust and Go,
    with separate proxy and origin identities.

Document each subsequent parity gap with its own acceptance tests before
exposing its settings. Sequence shared request and configuration changes
through the integration owner.

For Go changes run `gofmt -l .`, `go vet ./...`, and the native-attached test
suite with `CGO_ENABLED=0`. The repo's Go binding gate builds the matching
library and stages independent HTTP/3 peers. Use the release archive job for
external module and library installation. Compare public declarations before
and after refactors, and run the Rust gate when the adapter changes. Go race
checks can supplement the released configuration on hosts with a C toolchain.
[Go binding gate](check_go_binding.py),
[archive qualification](../../.github/workflows/go-artifacts.yml),
[Go race detector](https://go.dev/doc/articles/race_detector#Requirements).
