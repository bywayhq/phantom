# Phantom for Python

Make sync or async requests with reusable native connection pools and browser
profiles. Read bodies in chunks or collect them within an explicit byte limit.

```python
from phantom_http import Client

PROFILE = "chrome-159-windows"

with Client.browser(PROFILE, timeout_ms=30_000) as client:
    response = client.request_buffered(
        "GET", "https://example.com/", max_bytes=1_000_000
    )
    response.raise_for_status()
    print(response.status, len(response.content))
```

This example uses Chrome's Windows settings. Choose other profiles from the
[catalog](https://github.com/bywayhq/phantom/blob/main/crates/phantom-profile/catalog/profiles.json)
and reuse the client for later requests. The navigation context supplies
page-load headers by default. Override it on individual requests:

```python
with Client(profile=PROFILE, context="navigation") as client:
    with client.get("https://example.com/") as page:
        page.read(max_bytes=1_000_000)
    with client.get(
        "https://example.com/data",
        context="fetch",
        headers=[("Referer", "https://example.com/")],
    ) as data:
        print(data.json(max_bytes=1_000_000))
```

Async requests accept the same `context` option. Omit it to use the client
default, or use `"raw"` to omit its template for one request. Named contexts
must exist in the selected profile. Supported names are `navigation`,
`fetch`, `fetch_no_store`, `fetch_upload`, `script`, `stylesheet`, `image` and
`font`. Resource templates require `Referer`; fonts also require `Origin`.

The default protocol is negotiated from the profile. Set `protocol="h1"`,
`"h2"` or `"h3"` when you need an exact protocol.
Set it on an individual request to override the client, or use `"negotiated"`
to negotiate for that request.

`Profile.catalog_ids()` lists installed recipe IDs. Use
`Profile.catalog_entries()` to browse their metadata, or
`Profile.catalog_entry(name)` to inspect an exact ID or short selector.
Each entry includes its identity, per-layer support, sources and limitations,
and its default and available request contexts. For example,
`entry.evidence("http3")` returns its HTTP/3 record if one is present.
`profile.catalog_metadata` links a catalog-created profile to its record.

`Client.browser()` and `AsyncClient.browser()` accept a selector or a
`Profile` plus the usual client options, including `base_url` and `timeout_ms`.
They use the profile's attached template by default. Pass `context="raw"`
to omit it or name a different context on the client or a single request.

```python
from phantom_http import Client, Profile

profile = Profile.browser("chrome-159-windows", tls={"close_notify": False})
with Client.browser(profile, base_url="https://example.com/") as client:
    with client.get("/") as response:
        print(response.check_status().status)
```

`Profile.browser()` keeps the default template and accepts sparse `tls`,
`http1` and `http2` settings. Omitted fields inherit. For example,
`http2={"headers_priority": None}` clears the optional priority, while
`pseudo_header_order` replaces the entire list in the supplied order.
For other layers or a recipe without a default template, use
`Profile.from_declaration({"base": PROFILE, "context": "navigation", "overrides": {}})`.
Omitting `context` from a declaration leaves the profile without a default template.

`inspect()` groups required caller headers by context and protocol. A custom
profile reports its pinned base ID. Use `context="raw"` to omit the template.

## Install

Python packages are not published to PyPI yet. Install a matching candidate
from the [wheel workflow](https://github.com/bywayhq/phantom/blob/main/.github/workflows/python-wheels.yml):

```sh
python -m pip install path/to/file.whl
```

Candidates cover Linux x64 and arm64 with GNU libc (manylinux 2.28) or musl
(musllinux 1.2), Windows x64 MSVC, and macOS x64 and arm64. The musl wheels
bundle `libgcc` and `libstdc++`.
The wheels include dependency licenses and receipts with source, checksums and
tested hosts. Windows needs the x64 Visual C++ v14 runtime at least as recent as
the recorded build tools.

## Build from source

Use CPython 3.10+, Rust 1.88+ and the
[native build tools](https://github.com/bywayhq/phantom/blob/main/crates/phantom/src/docs/getting-started.md#install-the-build-tools).
From this directory, run `maturin develop` in a virtual environment with
Maturin 1.15.0. The package includes type hints and `py.typed`.

To install a source archive, run `pip install ./phantom_http-VERSION.tar.gz`.
It needs the same native tools and pins Rust 1.99.1 in `rust-toolchain.toml`.
If you override that compiler, recheck the build and runtime licenses.

## Ordered header hooks

Pass `header_hooks=(callback, ...)` to a client, an HTTP request or `event_source`.
Client callbacks run first, followed by request or source callbacks. Each sees
the preceding callback's changes:

```python
from phantom_http import Header, HeaderHookContext


def authorize(context: HeaderHookContext) -> None:
    if context.url.startswith("https://example.com/"):
        context.set(Header("Authorization", b"Bearer token", sensitive=True))
    context.append(("X-Job", "capture"))


with Client(profile=PROFILE, header_hooks=(authorize,)) as client:
    with client.get("https://example.com/") as response:
        response.read(max_bytes=1_000_000)
```

`context.method`, `context.url` and the ordered immutable `context.headers`
snapshot describe the initial request. `append`, `set` and `remove` preserve
ordered duplicates; `set` replaces the first match and removes later matches.
Names match ignoring ASCII case. Header values accept bytes, including existing
`Header` sensitivity marks. Edit limits include trailers and retain any larger
prepared-body allowance.

`AsyncClient` callbacks can return `None` or await asynchronous work on the
sending task's loop and context. `Client` callbacks must be synchronous and run
on its private loop; they must not re-enter that synchronous client. Hooks run
inside core preparation after prepared-body headers, before generated cookies,
templates and network I/O. They run once per send, including retries and
redirects. Cross-origin redirects still strip credential headers according to
`RedirectPolicy`; a sensitive mark alone does not identify a credential.
Client defaults survive forks and restored sessions; callbacks are not serialized
into encrypted snapshots. WebSocket openings do not use these Python hooks.

Pending hooks share the request's total timeout. Cancellation and abort cancel
the callback task and invalidate its context; later edits cannot reach a send.
Callbacks must cooperate with cancellation. Cleanup that exceeds the bounded
shutdown wait remains owned; call `abort` again after it can finish. Blocking
callback code cannot be preempted. Hook failures raise a redacted `Error` with
`kind="header_hook"`; its `original` attribute retains the original exception
and traceback, including a callback's own `CancelledError`.

Observe a logical request with `request_hooks=RequestHooks(on_request=...,
on_response=..., on_error=...)` on a client or request. `AsyncRequestHooks`
also accepts awaited callbacks. Observers borrow immutable metadata, run client
first and run once across retries and redirects. Errors retain `original`; a
failed error observer is retained separately as `hook_error`. Dedicated
EventSource observers run on every fresh GET, including reconnects. WebSockets
do not use them. Pass `without_client_hooks=True` on a request, prepared send
or EventSource opening to skip the client's header callbacks. Per-call header
callbacks, logical observers and redirect policy still apply.

## Streaming and lifetime

`AsyncClient` has the same options as `Client`. Use it inside an async event
loop and use `async with` for clients and responses:

```python
import asyncio
from phantom_http import AsyncClient


async def main():
    async with AsyncClient(
        profile=PROFILE, protocol="h2", context="navigation", timeout_ms=30_000
    ) as client:
        async with client.stream("GET", "https://example.com/") as response:
            async for chunk in response.iter_bytes():
                print(len(chunk))


asyncio.run(main())
```

Reads pull data on demand. `await response.read_chunk(maximum)` returns bytes
or `None` at EOF on async responses. Its limit is 1 byte through 1 MiB.
`read(max_bytes=N)`, `text(max_bytes=N)` and
`json(max_bytes=N)` consume the remaining body. Overflow closes the response.
`response.headers.get(name)` returns the first raw byte value, or `None`.
`get_list(name)` returns all matching values in order. Names match without
regard to case. The headers also remain a tuple of immutable
`ResponseHeader(name, value, sensitive)` records, preserving duplicate names,
raw bytes and compression markers.
Call `response.headers.links(max_bytes=16_384)` to parse ordered Link fields
as soon as the response head arrives. Each `Link` exposes its target, relations,
anchor and ordered parameters. Extended parameter values retain their encoded
bytes. `LinkParseError` gives the category, field index and byte offset.
`response.trailers` never reads the body. Its immutable snapshot is `pending`,
`unavailable` after failure or abandonment, or `complete` after validated EOF.
Complete `headers` use the same records; an empty tuple means no fields.
Completion survives later close and text/JSON parse errors.

Content stays encoded unless you pass request-only
`content_decoding=ContentDecoding.advertised(N)` and an `Accept-Encoding` header.
Import `ContentDecoding` from `phantom_http`. Its limit bounds the decoded stream;
`read(max_bytes=N)` separately bounds collection. Unknown or unadvertised codings
fail during reads. Headers remain unchanged. `decoded_content_codings` records
the selected chain in application order, independently of body completion.

`text()` uses your chosen Python codec and error policy, with UTF-8/strict
defaults. JSON uses Python's standard decoder. Collection bounds input bytes,
and parsing runs on your Python thread.

On an unread response, `iter_text(chunk_size=65536)` incrementally decodes its
declared charset using the Encoding Standard. It defaults to UTF-8 and honors
a Unicode BOM. Invalid charset metadata or malformed text raises `DecodeError`.
`iter_lines(max_line_bytes=1_048_576)` splits the decoded text on CR, LF or CRLF
and omits the delimiters. The line limit counts UTF-8 bytes. Use `for` or
`async for` according to the client, and close the response or iterator if
you stop early.

### Buffered responses

Use `request_buffered()` when you want the complete response in one call.
It accepts the same request options as `request()` and requires a response
body limit. Use `await` with `AsyncClient`.

```python
with Client(profile=PROFILE) as client:
    response = client.request_buffered("GET", "https://example.com/", max_bytes=262_144)
    response.raise_for_status()
    print(response.text())
```

The result is a `BufferedResponse` with immutable `content` bytes, status, URL,
protocol, ordered headers and trailers, and redirect and retry metadata.
Its `text()` and `json()` methods read the stored bytes, so you can use them
after the client closes. The limit applies to body bytes after any configured
content decoding. Overflow raises `BodyLimitExceeded` and releases the live
response. The status remains available for explicit checks.

## WebSockets

Use `client.websocket(url)` with `with`, or `async with` on an async client:

```python
with Client(profile=PROFILE, context="raw") as client:
    with client.websocket("wss://example.com/events") as socket:
        socket.send("hello")
        print(socket.recv())
```

The default is HTTP/1.1, matching Rust. Set `protocol="profile"` to use the
profile's connection policy, or `"h2"` or `"h3"` for an exact protocol.
Openings inherit the client's route, trust and cookies. Pass `proxy=None` for
direct access or pass a proxy URL or a typed [proxy route](#routing-and-trust)
to select the route for one opening. The route must support the selected
WebSocket protocol.
`headers` fills the profile's ordered opening fields.
`handshake_timeout_ms` inherits the profile deadline by default. Set `None`
to disable it, or a positive millisecond count for a finite limit.
`retry=WebSocketRetry(maximum=2, delay_ms=100)` enables connection-setup
retries before the opening reaches the origin. HTTP request timeouts,
retry/redirect policies and attempt budgets do not apply to WebSockets.

`send(str)` sends text and `send(bytes)` sends binary. `recv()` returns either
and raises `WebSocketClosed` on a peer Close. `receive()` also exposes
`WebSocketPing`, `WebSocketPong` and `WebSocketClose`. Ping replies are automatic.
Iteration ends on normal closure. One async reader and writer may run together.
`WebSocketLimits` bounds frames, reassembled messages and fragment counts.
Compression is off by default. Pass `permessage_deflate=True` for the
default offer or a `PerMessageDeflate` policy to select the ordered offer
parameters, local encoder window cap, compression level and empty-message
behavior. For example, pass
`PerMessageDeflate(offer_parameters=("client_no_context_takeover", "client_max_window_bits"))`
to offer both parameters in that order. After opening,
`socket.negotiated_permessage_deflate` gives the effective settings or `None`.
The message limit also bounds decompressed data.

Reads pull messages without a background Python reader. Cancelling an operation
aborts that socket. `close()` or async `aclose()` completes the peer handshake
within five seconds by default, adjustable with `timeout_ms`. A pending reader
can receive the peer's Close reply. `send_close()` only flushes Close, leaving
you to receive the reply. Pass `None` for an empty Close frame. `abort()`
releases the socket immediately.
A rejected handshake has a readable `WebSocketError.response`.
`client.close()` waits for admitted requests, uploads, responses and sockets.
If it times out, finish or close them and retry. Cancelling async shutdown
leaves that work usable. Use `client.abort()` to stop it and wait for cleanup.

## Send a body

Use `post`, `put`, `patch`, `get`, `head`, `delete` or `options` for common
methods, or `request(method, url)` for any method. They accept the same request
options. `stream(method, url)` closes the response when its context exits.

```python
with Client(profile=PROFILE, context="fetch") as client:
    with client.post("https://example.com/items", json={"name": "sample"}) as response:
        response.raise_for_status()
    with client.post(
        "https://example.com/search", form=[("tag", "a"), ("tag", "b")]
    ) as response:
        response.raise_for_status()
```

Choose one of `json`, `form`, `body` or `upload`. JSON uses Python's encoder,
UTF-8 and compact separators; `json=None` sends `null`. Form accepts an ordered
mapping or pairs, preserving duplicate names. JSON and form bodies default to
a 16-MiB encoded limit; change it with `maximum_body_bytes`. They supply their
Content-Type after your caller headers. An existing matching header keeps its
position; conflicts and duplicates fail before sending. Template slots retain
the protocol's header placement.

`params` accepts a mapping or ordered pairs and appends to an existing query.
Duplicate names stay ordered, `None` values are omitted, and booleans become
`true` or `false`. Existing query escapes are preserved.

Use `body=b"..."` for replayable bytes or `upload=path` for a one-shot file
stream. Files use their opened length: growth is excluded and shrinkage fails.
You can also pass an async iterable of bytes to `AsyncClient`, or an iterable
to `Client`. Producers are one-shot. Native demand copies at most 64 KiB per chunk.
Set `body_length=N` for a known length. Checks cover demanded bytes and observed
EOF; unread suffixes are not validated. The total deadline includes file setup
and remains active after an early response.
Use `await client.aclose()` for explicit async shutdown; `close()` remains
available with the same awaitable behavior.

Set `trailers=(Header("X-Final", b"value"), ...)` for ordered static trailers;
HTTP/2 and HTTP/3 send their names in lowercase. `expect_continue_ms=1000` opts into
100-continue; `None` disables it and zero is a zero wait. The wait spends the
request's head/total deadlines. Headers and trailers share a 256-field/64-KiB
input bound; core trailer restrictions also apply.

Wrap an iterable in `StreamingBody(source, replay_limit=1_000_000)` to retain
data for another attempt allowed by the redirect or retry policy. The first
attempt streams on demand. If the body exceeds the limit, that attempt can
finish sending it and subsequent body-bearing attempts lose replay. Create
a fresh owner for each logical request.

Use `StreamingBody(source, trailer_names=("x-final",), trailers=finish)` when
the trailer values depend on the body. The callback runs once when the
transport asks past the last data chunk. The declaration sets the wire order.
Supply matching names and duplicate counts. HTTP/2 and HTTP/3 send the names
in lowercase. Dynamic trailers are bounded to 100 fields and 32 KiB.
`AsyncClient` accepts an async iterable and an ordinary or awaitable trailer
callback. `Client` uses synchronous
iterables and callbacks. Choose static or producer-supplied trailers for each
upload. A replay retains the terminal frame separately from the data byte limit.

`PreparedBody.form(pairs, maximum_bytes=N)` encodes ordered UTF-8 pairs.
`PreparedBody.multipart(parts, boundary="explicit", maximum_bytes=N)` accepts
ordered `MultipartPart(name, str_or_bytes, filename=None, content_type=None)`
values. Import these types from `phantom_http`. Both return immutable native
bodies reusable as `body=prepared` across requests and clients. The cap includes
encoded framing; multipart text normalizes newlines and byte parts stay exact.
Declare a Content-Type template slot or supply `("Content-Type",
prepared.content_type)` in your chosen header position. `prepared.length` is the
encoded size; `to_bytes()` makes an explicit copy. No files or producers are read.

For a one-shot upload, mix these fields with `MultipartPart.stream(name, iterator)`
or `MultipartPart.file(name, path)`. Files open on demand; sources are read in order.

```python
from phantom_http import MultipartPart, StreamingMultipartBody

parts = [MultipartPart("tag", "one"), MultipartPart.file("file", "data.bin")]
body = StreamingMultipartBody(parts, boundary="explicit", maximum_bytes=1_000_000)
```

Pass it as `body=body` with the same Content-Type placement. The first request
takes ownership of the sources. The encoded cap includes framing.

Use `await response.aclose()` to wait for cooperative producer cleanup.
Noncooperative cleanup can time out and remains owned for a later close.
`Error.original` and `.cleanup_error` expose upload failures explicitly;
error messages omit their text.

Close an unused response or leave its context manager. Concurrent reads fail.
Cancelling a request interrupts setup/upload; cancelling a read closes that
response. Other multiplexed streams remain usable. Cleanup may finish later.

## Request settings

Protocols are `h1`, `h2`, `h3` and `negotiated` (HTTP/2 or HTTP/1.1). Direct
`h2` with an HTTP URL uses cleartext prior knowledge. Unknown profiles and
unsupported combinations fail. Redirect following and caller retries are opt-in.

Use `redirect_policy=RedirectPolicy.limited(5)` on a client or request.
Add `credential_headers=("x-api-key",)` to strip custom secrets permanently
when a redirect changes origin. Standard credentials are always stripped.
Use `RedirectPolicy.custom(5, callback)` to decide each proposed hop. The
callback receives a `RedirectAttempt` and returns `RedirectDecision.FOLLOW`,
`STOP` (return the unread redirect response), or `REJECT`. AsyncClient also
awaits async callbacks on your event loop. Client requires synchronous callbacks.
Callback failures keep the original exception in `Error.original`. Callbacks
share the request deadline and cannot restore stripped credentials. EventSource
inherits the client policy; pass `redirect_policy=` to replace it for every GET.
Use `network=NetworkOptions(public_only=True)` to admit only public destination
IPs for new direct connections. Proxies and custom streams are unsupported;
existing connections remain reusable.
`redirect_history_limit=3` retains the first selected hops, including their URLs.
Use `retry_policy=RetryPolicy(status_retry=StatusRetry(statuses=(503,),
maximum=2, delay=0.1))` for eligible status retries. Import these types from
`phantom_http`. Connection retries, replay controls, capped backoff, jitter and
bounded `Retry-After` use the same core policies. Delays are seconds. Request
policies replace client policies; empty policies disable them. Attempts share
the total deadline and budget, with the core's body-replay and credential rules.

Pass `context="navigation"` or `"fetch"` for that catalog profile's headers.
Omit the request context or use `None` to inherit the client default; `"raw"`
omits its template. Headers are ordered
pairs, including duplicates: `headers=[("x-example", b"value")]`. Values accept
bytes or Latin-1 text. H2/H3 send caller names in lowercase. Use
`Header("x-secret", b"value", sensitive=True)` for never-index encoding.

Use `RequestTemplate.from_profile(profile, context="fetch")` to prepare one
profile's header template for use across requests. Pass `template=template` and
fill declared per-request fields with ordered `slot_headers`, for example
`slot_headers=[("referer", "https://example.com/")]`. The template supplies
the fields' spelling and position. Supplying the same slot in `headers` and
`slot_headers` raises an error. Invalid slot fills fail before an attempt.
Choose either `template=` or `context=` for a request.

Responses expose ordered byte-valued headers, `status`, `url`,
`redirects_followed` and `connection_setup_retries`. The last count covers
caller-enabled setup retries only. HTTP error statuses remain responses until
you call `raise_for_status()` or `check_status()` for a 4xx or 5xx status.
On success, `raise_for_status()` returns `None` and `check_status()` returns the
same response for chaining. Neither consumes a streaming body.

### Prepare a reusable request

`build_request()` snapshots ordered headers, slots, trailers and query fields.
It encodes JSON or form data once and returns a `PreparedRequest`. Call
`send()` when you are ready to dispatch it.

```python
with Client(profile=PROFILE, base_url="https://example.com/") as client:
    request = client.build_request(
        "POST",
        "events",
        params=[("tag", "one"), ("tag", "two")],
        json={"event": "ready"},
    )
    with client.send(request) as response:
        response.raise_for_status()
```

`AsyncClient.build_request()` is also synchronous. Await `AsyncClient.send()`
to receive the response head. The sending client resolves relative URLs and
applies its defaults. Pass per-send hooks, diagnostics or a shared attempt
budget to `send()`. Use `request()` or `stream()` for a one-shot upload producer
or a file upload.

### Import an HTTP/1.1 request

`client.request_from_http1(url, message, maximum_bytes=N)` imports one complete
CRLF-framed HTTP/1.1 message, then sends it through the normal request path.
Supply the absolute HTTP(S) destination. Its path and query must match the
request target and its authority must match the single `Host` field, including
any explicit port. A body requires a single matching `Content-Length`.
Transfer coding, upgrades and proxy authorization are rejected.

The byte limit covers the entire message. The parser also caps the head at 32
KiB and 100 fields. Phantom regenerates `Host`, preserves ordinary field
spelling and duplicate order, and marks imported fields sensitive. The
client's templates, hooks, routes and replay policies still apply. Invalid
messages raise `RawRequestError` with a redacted failure kind before network I/O.

## Routing and trust

HTTP requests inherit the client's proxy. Pass `proxy=None` to connect
directly for one request, or pass a proxy URL or object to select another route.
The setting applies to the verb helpers and streaming requests as well.

Use `alt_svc_alternative=AltSvcAlternative(host, port)` on an exact HTTP/3
request to select the QUIC destination explicitly. The URL still supplies the
HTTP authority, TLS name, and certificate identity. A failed alternative setup
returns the HTTP/3 failure. Enable learning with
`NetworkOptions(max_alt_svc_origins=32)`. Add
`alt_svc_race=AltSvcRace(origin_delay=0.3)` to race setup against the origin.
Durations use seconds, and the winner receives the request. Use
`AltSvcRttDelay(capacity=64, max_age=60)` as `origin_delay` to use recent RTT
history.

`base_url="https://example.com/api/"` resolves `"child"` to `/api/child`;
`"/child"` starts at the origin root. Routing defaults to direct. `proxy`
accepts HTTP(S), SOCKS4(a) and SOCKS5(h) URIs. Use
`Proxy(uri, username="user", password="secret")` for HTTP Basic or SOCKS5 auth;
credentials belong outside the URI. `Trust(roots=(der,), proxy_roots=(der,))`
adds separate origin/proxy roots while retaining certificate verification.
`Trust(server_spki_pins=(digest,), proxy_server_spki_pins=(digest,))` adds
optional origin/proxy pin policies: one to 32 supplied SHA-256 digests of the
leaf's DER SubjectPublicKeyInfo, each exactly 32 bytes. Pins supplement verified
trust; `None` omits a policy, and an empty tuple is invalid. A proxy pin requires
TLS when a proxy is used; direct routes remain usable.

Use `HttpProxy` for an explicit HTTP proxy transport, challenge-driven Digest,
or ordered CONNECT fields. Set `transport="h2"` for an HTTPS proxy that
negotiates HTTP/2. Set `auth="digest"` with credentials and pass ordered
`connect_headers` for the tunnel handshake. Select the origin protocol
independently.

Use `Socks4Proxy("socks4a://proxy.example", user_id="client")` to send a SOCKS4
user ID, or `Socks5Proxy("socks5h://proxy.example", username="user",
password="secret")` for SOCKS5 username/password negotiation. The `socks4` and
`socks5` schemes resolve the target locally. Use `socks4a` or `socks5h` for
proxy-side target DNS. SOCKS5 offers both unauthenticated and username/password
methods when credentials are configured.

Use `ConnectUdpProxy` with an HTTPS URI template containing `target_host` and
`target_port` for an exact HTTP/3 request. Its `transport` selects the outer
proxy leg. Origin and proxy certificate verification use their respective
trust settings. Reuse the same route object to share eligible proxy sessions.

Pass a typed route to `proxy=` when constructing a client, building or sending
an HTTP request, or opening a WebSocket or EventSource. Each opening keeps its
route, including across EventSource reconnects. Omit `proxy` to inherit the
client default, or pass `None` for a direct route.

Pass `environment_proxies=EnvironmentProxies.from_env()` to opt into proxy
environment variables. The snapshot reads `HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`, `NO_PROXY` and their lowercase forms once. Lowercase values
take precedence, and CGI environments ignore uppercase `HTTP_PROXY`.
Use `EnvironmentProxies.from_values({"https_proxy": proxy_url, "no_proxy":
"localhost,.internal.example"})` to supply values directly. Invalid settings
raise `EnvironmentProxyError` with the variable name and error kind.

A request or opening's `proxy=` takes precedence over the client's `proxy=`.
Either explicit setting overrides the environment snapshot, including
`proxy=None` for a direct connection. Otherwise, the snapshot checks
`NO_PROXY` against the logical origin before selecting a proxy, including
after a redirect. Encrypted whole-session checkpoints require a client without
an environment proxy snapshot.

For client authentication, parse a reusable native owner with
`ClientCertificate.from_pem(chain_bytes, key_bytes)` or
`from_der((leaf_der, intermediate_der), key_der)`. Keys must be unencrypted;
inputs are bounded as described by `ClientCertificate`. Pass it as
`client_certificate=identity`, or use ordered
`client_certificates_for=(("https://api.example", identity),)` overrides.
The last matching origin wins; server verification remains enabled. Certificates
are sent only when requested by an origin, never on the outer proxy TLS hop.

Pass `network=NetworkOptions(host_overrides=(HostOverride("api.example",
("127.0.0.1",)),), local_addresses=("127.0.0.1",))` to override DNS and bind
sources while keeping SNI and Host. `interface` binds a named interface; missing
source families never fall back to an unbound socket. Import both types from
`phantom_http`. Overrides are ordered: the last matching host wins; an empty
address tuple blocks resolution. Network settings share 1024 entries and 64 KiB.

Use `DnsOverHttps` or `DnsOverTls` for encrypted DNS with explicit bootstrap
addresses and verified endpoint identity:

```python
from phantom_http import DnsOverHttps, NetworkOptions

network = NetworkOptions(
    dns=DnsOverHttps(
        endpoint="https://dns.example/dns-query",
        bootstrap=("192.0.2.53",),
        timeout=2,
        max_concurrent=8,
    )
)
```

Pass `network` to either client. DoH uses HTTP/2; DoT takes `server_name` and
IP:port bootstrap strings. Both connect directly, independently of application
proxy/source settings, with no system or cleartext fallback. `roots` adds DNS-only
DER trust anchors. `dns_cache=None` disables address caching; omission keeps the
profile policy and record lifetimes. Pass
`DnsCacheSettings(max_entries=256, ttl=30, negative_ttl=5)` as `dns_cache=` to
set an explicit address-cache policy. Durations are in seconds. `ttl` applies to
positive answers without a record lifetime. Set `min_record_ttl`, `stale_grace`,
`system_ttl` and `max_unusable_addresses` for finer control.

Set `https_records=True` in `NetworkOptions` together with an encrypted DNS
endpoint and `max_alt_svc_origins`. The same endpoint handles address and HTTPS
record queries. Discovery applies to eligible direct connections and caches
answers under the Alt-Svc origin limit.

Set `alt_svc_https_lookup_timeout=0.2` to look up HTTPS records for a learned
direct HTTP/3 Alt-Svc destination before connecting. The timeout is in seconds.
The profile must enable HTTP/3 ECH from HTTPS records. The origin still supplies
the certificate name and HTTP authority. The default is origin-only lookup.

Set `NetworkOptions(http3_early_data=False)` to disable HTTP/3 0-RTT, or
`True` to enable it for a profile with HTTP/3 and TLS session tickets. Omit
the setting or pass `None` to use the profile. HTTP/3 early data is replayable.
Only bodyless `GET`, `HEAD`, `OPTIONS` and `TRACE` requests without trailers
can be sent before the resumed handshake completes.

Set `https_record_checkpoint_namespace` to enable whole-session export with
discovery. Give matching export and restore clients the same namespace only
when their DNS trust, bootstrap, resolver policy and network scope allow them
to reuse the same answers. It must be 1 to 256 UTF-8 bytes without control
characters. Without a namespace, discovery clients can still export cookies,
tickets and Alt-Svc state individually.

For your own DNS implementation, pass `DnsResolver(callback)` in `network.dns`,
or `AsyncDnsResolver(callback)` for an async callback on the creating event loop.
The callback receives a hostname and returns `DnsAnswer.positive(ips, ttl=30)`
or `DnsAnswer.negative("nxdomain")`. One owner can serve several clients and
forks. Callback failures retain their original exception; there is no fallback.
Close the resolver after its clients (`close` or `await aclose`). It waits for
callbacks even after lookup timeout; `timeout_ms` bounds this retryable wait.

On Linux and macOS, `NetworkOptions(unix_socket="/run/service.sock")` opens
direct H1/H2 connections through that path while retaining the request URL's
authority and TLS verification. Forks retain it; encrypted checkpoints, proxies,
H3 and DNS/source overrides cannot be combined with it. TCP profile options do
not apply. Windows returns a typed unsupported-platform error.

Pass `pool=PoolOptions(max_concurrent_http1_requests_per_origin=2)` to tune
operational pool limits. Import `PoolOptions` from `phantom_http`; omitted
fields retain core defaults. Counts apply per pool key (origin and route),
retention counts entries, and `negotiated_setup_wait_limit` is seconds. These
limits are separate from profile wire settings and binding admission.

Use `max_http2_proxy_connections_per_route` to let a route open additional
HTTP/2 proxy connections when its existing connections reach their tunnel
limits. The default is one and the maximum is eight. Use
`max_client_hint_origins` to bound the origins retaining learned `Accept-CH`
state. The default is 64.

Set `http1_write_strategy="queued"` on either client to keep HTTP/1.1 body
buffers separate from the header buffer. The default, `"automatic"`, selects
buffering based on the connected stream's vectored-write support. The choice
can affect TLS record grouping while preserving HTTP fields and framing.

### Custom TCP connectors

Use `AsyncTcpConnector` when your application needs to select how direct TCP
connections open. The callback receives a `ConnectTarget` with the URL host
and effective port. It can return the pair from `asyncio.open_connection()`.

```python
import asyncio

from phantom_http import AsyncClient, AsyncTcpConnector, ConnectTarget


async def connect(target: ConnectTarget):
    return await asyncio.open_connection(target.host, target.port)


async with AsyncClient(
    profile=PROFILE, tcp_connector=AsyncTcpConnector(connect)
) as client:
    async with await client.get("https://example.com/") as response:
        print(await response.text(max_bytes=8192))
```

Return a fresh, connected plaintext stream on each call, including for HTTPS.
Phantom runs TLS and verifies the URL host. It also owns the HTTP authority,
deadlines, and connection pools. The callback owns DNS and socket setup.
This option applies to direct HTTP/1.1, HTTP/2 and ALPN on `AsyncClient`.
Proxy routing, HTTP/3, discovery, Phantom-managed DNS and source binding are
incompatible with a custom connector. Portable session and TLS ticket
snapshots are unavailable for these clients. In-memory TLS resumption still
works.

A custom stream can implement `AsyncByteStream`. Its `read(maximum)` returns
at most that many bytes, with empty bytes indicating EOF. Its `write(data)`
accepts the full buffer and awaits flow control. `write_eof()` closes the
write direction, and `aclose()` closes the stream. One read and one write may
be active together. Once Phantom adopts a stream, it owns closing it.
Invalid or already-owned results are rejected before adoption.

Keep each client's first-use event loop running through `close()` or
`abort()`. A cancelled open unwinds on that loop, and a late stream returned
by the callback is closed. Client shutdown waits for stream cleanup within
its deadline. A timed-out shutdown can be called again after cleanup settles.
`max_concurrent` limits opening callbacks per client. `fork()` keeps the
opener with independent pools and callback admission. Use
`fork(tcp_connector=...)` to replace the opener on a custom-connector client.

## Budgets and deadlines

Attach one `AttemptBudget(maximum)` as `budget` across requests and clients.
Origin attempts, including internal resends, spend it atomically. Admissions
are not refunded, even if no bytes are sent. DNS, setup and proxy negotiation
are separate. `try_admit()` charges attempts made outside Phantom only.

Use `timeout_ms` for a total deadline through body completion, or client
`Timeouts(connect=5, total=30)` for phase limits in seconds. Phases are
`pool_admission`, `connect`, `response_head`, `read_idle` and `total`.
Response-head time includes upload. Omitted client limits are disabled.
Request `TimeoutOverrides` inherits omitted fields, disables `None` fields
and applies finite nonnegative numbers, including zero. For example,
`TimeoutOverrides(total=None, read_idle=2)` disables total but limits idle reads.
Do not combine `timeout_ms` and `timeouts`. Total zero rejects before sending;
other zero phase timers can race ready work.

## Manage session state

Cookies are enabled by default. Use `client.cookies.set(url, set_cookie)`,
`for_url(url)` and `clear()`; `cookies=False` disables storage. Matching uses
top-level navigation semantics, independently of the header template.

Pass `cookies=CookieLimits(max_cookies=1000)` to size the client's jar. The
defaults are 4096 bytes per Set-Cookie field, 180 cookies per registrable
domain, and 3300 cookies total. Set `max_cookie_bytes`,
`max_cookies_per_domain`, and `max_cookies` independently. The jar rejects
oversized fields and evicts cookies when a count exceeds its limit, starting
with the least recently used non-Secure cookies. Forks keep the configured limits.

`close_idle_connections()` retires idle connections; `refresh_connections()`
retires pools while active responses finish. Both retain learned state. Clear
it explicitly with `clear_session_tickets()`, `clear_dns_cache()`,
`clear_client_hints()`, `clear_alt_svc()` or `clear_alt_svc_racing_history()`.
These clears are synchronous; the pool controls are awaitable on `AsyncClient`.

`close(timeout_ms=5000)` closes admission and waits for active work. Read or
close bodies first. Expiry leaves admission closed; other clients stay usable.

Use `client.fork(sharing=SessionSharing(cookies=True, tickets=True))` for new
pools sharing selected live state. Import `SessionSharing` from `phantom_http`;
selectors are `cookies`, `dns`, `client_hints`, `discovery` and `tickets`, all
false by default. Selected learning, expiry and clearing are shared; other state
starts empty. Sharing does not enable disabled features. Profile, routes, trust
and timeouts are retained. Close either client independently, or fork a closed
source into an open client. Sync forks retain the creating-thread rule.

Transfer individual stores with `snapshot = client.export_cookies()` and
`client.import_cookies(snapshot)`. `CookieSnapshot.entries` contains editable
frozen `CookieSnapshotEntry` values. Imports keep held cookies and validate all
entries before mutation. `CookieSnapshotError.entry_index` identifies a rejected
entry. Disabled storage exports `None`; enabled empty storage exports an empty
snapshot. Snapshot values contain credentials.

`export_alt_svc()` and `import_alt_svc(snapshot)` transfer direct alternatives;
use `NetworkOptions(max_alt_svc_origins=256)` to enable discovery. Entries use
integer `expires_at_ns` Unix timestamps. Exports round down to whole seconds;
imports reject timestamps the host cannot represent exactly.

Use `export_session_tickets(key)` and `import_session_tickets(data, key)` for
encrypted tickets alone, with a 32-byte key. Matching caches are replaced after
core validation. `receiving_routes` adds request-only routes, as for checkpoints
below. Await transfer methods on `AsyncClient`; running native CPU work releases
the GIL and continues if the await is cancelled.

Export encrypted state with `checkpoint = await client.export_session(key)`,
then `restored = await client.restore_session(checkpoint, key)`; sync clients
have the same methods. Supply a secret random 32-byte key. Checkpoints contain
enabled cookies, direct Alt-Svc, TLS tickets and opted-in completed HTTPS
records, within 32 MiB. Address DNS, client hints and racing history start empty.
Restore uses the receiving client's compatible configuration and returns
independent pools. `receiving_routes` lists request-only ticket
routes (URI strings, `Proxy`, or `None` for direct). Core expiry and isolation
checks apply; unsupported state/configuration raises `SessionSnapshotError`.
No configuration or file I/O is serialized. Already-started CPU work continues
if the awaiting task is cancelled; an unpublished restored client is discarded.

For caller-owned storage, implement `SessionStore.save(name, snapshot)` and
`load(name) -> bytes | None`; `AsyncSessionStore` has the same async methods.
Backends receive encrypted bytes, never keys. For example, on a sync client:

```python
client.save_session(store, "job/session", key, timeout=5)
restored = client.load_session(
    store, "job/session", key, timeout=5, receiving_routes=(None,)
)
```

Await these methods on `AsyncClient`. `None` means absence; backend failures
raise `SessionStorageError` with the original exception in `original`.
Names must be nonempty, at most 256 UTF-8 bytes, with no control characters.
Backends must bound reads to 32 MiB before collection and own bounded admission,
write ordering and durability. Async backends must yield promptly and release
resources on cancellation. One positive `timeout` in seconds covers encoding,
storage and restore; expiry raises `TimeoutError`. Blocking sync backends and
already-running CPU work cannot be preempted. A late restored client is discarded;
timeouts cannot undo an accepted external write. Close each returned client.

## Transfer limits and counters

Use one `TransferControl(limits=TransferLimits(download_bytes=1_000_000))`
across requests with `transfer_control=control`; both classes are imported from
`phantom_http`. Optional upload/download caps accept zero; integer
`upload_bytes_per_second` and `download_bytes_per_second` rates must be positive.
Downloads count encoded body bytes. `control.snapshot()` returns five exact
body counters; reserved quota survives cancellation and decoded frames can lead
the application's buffered cursor. Headers and transport overhead are excluded.
Caps apply across attempts; failures retain `Error.kind == "transfer"`.

## Observe a request

Pass a fresh `RequestDiagnostics(maximum_events=128)` as `diagnostics=` to
observe one request. `snapshot()` returns `None` before attachment, then frozen
records with exact nanosecond timings and available endpoint/TLS/certificate
facts. Missing values are unobserved; overlapping intervals must not be summed.
Response-head completion is separate from body completion. The single-use
observer survives failure or cancellation; capacity omissions are counted.

## Debug transport

Pass `transport_diagnostics=TransportDiagnostics(key_log_capacity=64)` to
queue TLS 1.3 secrets for the client's origin and proxy connections. The
queue accepts up to 65,536 lines. Read `client.key_log.dropped_line_count` to
see how many lines the queue discarded. Use
`client.key_log.write_pending(path)`, or await `awrite_pending(path)`, to
append queued lines in NSS format. Forks share the queue. An open failure
leaves it intact. A write failure consumes the line that failed and leaves
later lines queued. Key logs can decrypt recordings of these connections.
Keep the file private and use it only for connections you control.

Set `TransportDiagnostics(qlog_dir=path)` to write one `.sqlog` file per
new QUIC connection. Supply an existing directory. A file creation error
fails that connection before the handshake. Writes are buffered, and later
write or flush failures can truncate the trace. Manage the directory's
retention and permissions. Select either option independently or combine
them in one `TransportDiagnostics` instance.

## Author profiles

```python
import json
from phantom_http import Profile

profile = Profile.from_catalog(PROFILE, context="fetch")
document = profile.describe()
custom = Profile.import_json(json.dumps(document).encode("utf-8"))
with Client(profile=custom, protocol="h1", context="profile") as client:
    with client.request("GET", "https://example.com/") as response:
        body = response.read(max_bytes=1_000_000)
```

`describe()` returns an editable mapping; `export_json()` returns its complete
JSON bytes. Import validates the schema, ordering and 16 MiB input limit.
`ProfileError.kind` and `.field` identify failures without supplied values.
Documents can contain literal headers; treat them as sensitive.

Profiles are immutable. Import creates new settings with `catalog_id=None`.
Use `context="profile"` for an imported client's attached default template.
Version-2 imports retain named contexts for client defaults and individual
requests when the document includes those contexts.

Open an existing offline bundle by reading its bytes and selecting an exact
profile name:

```python
from pathlib import Path

from phantom_http import Client, ProfileBundle

bundle = ProfileBundle.from_json(Path("profiles.json").read_bytes())
with Client(profile=bundle["custom/chrome"]) as client:
    with client.get("https://example.com/") as response:
        print(response.status_code)
```

`ProfileBundle` is a read-only mapping that lists names in sorted order.
Its `sha256` identifies the exact input bytes. Its `id`, `revision` and
`provenance(name)` describe publisher-supplied metadata. Loading a bundle
never resolves the provenance references. `provenance(name)` returns an empty
tuple for an entry with no references and raises `KeyError` for an unknown name.

Use `Profile.import_ja3(text, base=profile)`, `import_akamai`,
`import_ja4(text, format="original", base=profile)`, `import_client_hello`
or `import_quic_transport` for partial observations. Each returns an immutable
`ImportedProfile` with `profile`, `observed_fields` and `supplemented_fields`.
JA3/JA4 require raw descriptions, not hashes. JA4 also accepts `format="sorted"`.
ClientHello input includes its four-byte handshake header, without TLS records;
QUIC input is extension 57's payload. Missing settings come from the explicit
base.

## Server-sent events

Use `client.events(method, url, **request_options)` to read one response. It
accepts the same contexts, bodies and policies as `request()`:

```python
async with client.events("GET", "https://example.com/events") as events:
    async for event in events:
        print(event.event, event.data, event.id)
```

The synchronous client supports `with` and `for`. You can also convert an
unread response with `response.events()`. `SseLimits` defaults to 64 KiB per
line and 1 MiB per event block. Invalid metadata leaves the body readable.
Streams expose `last_event_id`, `retry_ms` and `response`; they do not reconnect.
SSE validation and limit failures raise `SseError`; body failures retain their
request error category. Closing or cancelling a read releases its response.

For bounded reconnection, select an exact protocol:

```python
async with client.event_source(
    "https://example.com/events", protocol="h2", max_reconnects=3
) as source:
    async for event in source:
        print(event.data)
```

Sync clients use `with` and `for`. Sources retain event IDs, server retry
delays and their selected [proxy route](#routing-and-trust). `idle_timeout`,
`initial_retry` and `min_retry` use seconds. Cancel a
pending read to pause it, or close the source to stop reconnects. Supplied
`headers` replace the defaults; `LastEventId("last-event-id")` positions the
managed ID. Head fields describe the initial response. Phase `timeouts` apply
through each response head; use `idle_timeout` for event reads, rather than
`timeouts.read_idle`. Header hooks run once per fresh GET, including reconnects;
`without_client_hooks=True` skips inherited header hooks. The managed ID cannot
be edited. Client policies apply;
per-request contexts, budgets, bodies, transfers and diagnostics use the
one-response `events()` API above.

## Synchronous calls and errors

`Client` uses one reusable Python event loop. Call it from its creating thread,
outside an active event loop. Client and response support `with`; Control-C
cancels and settles pending work before rethrowing.

Failures derive from `Error` and expose `kind`, `protocol` and `timeout_phase`.
Specific errors include `TimeoutError`, `AttemptBudgetExhausted`, `ClientClosed`,
`BodyLimitExceeded` and `DecodeError`. Messages omit request inputs and backend
causes. Cancellation remains `asyncio.CancelledError`. Argument conversion can
raise Python's usual type/value/overflow errors. `HTTPStatusError.response`
retains the response and its readable body.

## Next

See the [library guides](https://github.com/bywayhq/phantom/blob/main/crates/phantom/src/docs/overview.md).
For module ownership, style, and Rust feature coverage, see the
[Python binding architecture](https://github.com/bywayhq/phantom/blob/main/bindings/python/ARCHITECTURE.md).
After `maturin develop`, run the loopback tests from this directory with
the independent HTTP/3 peer setup:

```sh
python ../../scripts/dev/binding_h3_peer.py -- uv run --active --no-project \
  --with h2==4.4.1 python -m unittest discover -s tests
```
