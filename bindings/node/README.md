# Phantom for Node.js

Make requests with reusable native connection pools and explicit browser
profiles. CommonJS and ESM are supported on Node.js 22 and 24.

On Windows, prefer Node.js 24.24.0 or a newer patched 24.x runtime. Node.js
24.15.0 can terminate during loopback TCP connects, including those made by
a local proxy. See [libuv's Windows fix](https://github.com/libuv/libuv/pull/5107).

```js
import { Client } from '@byway/phantom';

const client = Client.browser('chrome-159-windows');
try {
  const response = await client.get('https://example.com/', {
    timeoutMs: 30_000,
    headers: [{name: 'accept-encoding', value: Buffer.from('gzip, br')}],
    contentDecoding: {mode: 'advertised', maximumDecodedBytes: 1024 * 1024},
  });
  try {
    console.log(response.status, await response.text(1024 * 1024));
  } finally { response.close(); }
} finally { await client.close(); }
```

This example uses Chrome's Windows settings. Use `profiles()` to list other
profiles, and reuse the client for later requests. The navigation context
supplies page-load headers.

Override `context` on individual requests to mix page loads and fetches on
the same client. For example:

```js
const response = await client.get('https://example.com/data', {
  context: 'fetch',
  headers: [{name: 'Referer', value: Buffer.from('https://example.com/')}],
});
response.close();
```

Use `Profile.fromCatalog(name).contexts` to check available contexts, including `script`,
`stylesheet`, `image` and `font`. Use `raw` to skip the template for one request.

`profiles()` lists installed recipes. `Client.browser(selector)` attaches the
selected recipe's declared default.

```js
import { Client, Profile } from '@byway/phantom';

const profile = Profile.browser('chrome-159-windows', {tls: {close_notify: false}});
console.log(profile.inspect());
const client = Client.browser(profile, {baseUrl: 'https://example.com/'});
try {
  const response = await client.get('/', {timeoutMs: 30_000});
  console.log(response.status);
  response.close();
} finally {
  await client.close();
}
```

`Profile.browser` inherits the recipe's default template and unchanged settings.
Arrays replace complete lists in order. Use `null` to clear optional settings
such as `tls.alps`. For other document fields, use
`Profile.fromDeclaration({base, context, overrides})`. Omitting its context
leaves the template unset. `inspect()` reports the pinned base ID and required
caller headers.

`Client.browser` accepts a selector or a Profile plus client options. The route
defaults to direct. Set `context: 'raw'` to omit the template.

## Install

Packages are not published to npm yet. Download a matching candidate from the
[package workflow](../../.github/workflows/node-packages.yml) and install it:

```sh
npm install ./package.tgz
```

Candidates cover Linux x64 and arm64 (glibc 2.28 or later, or musl), Windows
x64 MSVC, and macOS x64 and arm64 on Node 22 and 24. On Alpine, the addon uses
the system `libstdc++` and `libgcc`, which Node.js also needs. Each includes licenses and a receipt with source, checksums and tested
hosts. The native library is included. Windows needs the x64 Visual
C++ v14 runtime at least as recent as the recorded build tools.

## Build from source

Install the repository's
[native build tools](../../crates/phantom/src/docs/getting-started.md#install-the-build-tools).
From the repository root:

```sh
scripts/dev/with-cargo-lock.sh cargo build -p phantom-node --locked
cd bindings/node
npm ci --ignore-scripts
npm run copy-native
```

## Send a request

Set `context`, `protocol` and ordered `headers` once on the client. Requests
can override them. Protocol defaults to `negotiated`; exact choices are `http1`,
`http2` and `http3`. `response.protocol` reports the actual protocol. A composed
`Profile.fromCatalog(id, context)` supplies its attached context automatically.
Otherwise choose a context on the client or request: `raw` for caller headers,
or a catalog context such as `navigation`. Unsupported combinations fail.

Use `get`, `head`, `post`, `put`, `patch`, `delete` or `options`, or
`request(url, {method})` for another method. `request(url)` defaults to GET.
Fetch's `redirect` option is rejected before sending. Use
`redirectPolicy: {mode: 'none'}` to receive the redirect response itself.

```js
const response = await client.post('https://example.com/messages', {
  json: {message: 'hello'},
  query: [['tag', 'one'], ['tag', 'two']],
});
try { console.log(await response.text(1024 * 1024)); }
finally { response.close(); }
```

`body: 'text'` encodes UTF-8. `json` uses `JSON.stringify`; `form` accepts
`URLSearchParams` or ordered string pairs. Choose one payload. These helpers
set the content type and exact length through the core's prepared-body rules.
An explicit content type must match; duplicates fail. Byte bodies stay raw.
`query` accepts the same ordered fields and appends them to the URL, preserving
existing query spelling. URLs can be strings, relative to `baseUrl`, or `URL`
objects. Buffered bodies are limited to 16 MiB, URLs to 65,536 encoded bytes.

Headers are ordered `{name, value: Uint8Array, sensitive?}` entries, including
duplicates. H2/H3 send caller names in lowercase, at the same position. `response.headers` retains
received spelling, order, raw bytes and actual `sensitive` markers.
Inputs are copied before async work; shared byte buffers are rejected.
Client defaults are copied at construction. Request fields replace defaults
with the same name, ignoring case. Other defaults come first, then request
fields in their supplied order. Forks and restored clients inherit defaults.

Client and request `headerHooks` run in order after body metadata is prepared,
once before the first HTTP attempt. An async hook can obtain a token and call
`context.set({name: 'Authorization', value: Buffer.from(token), sensitive: true})`.
Use `skipClientHeaderHooks: true` to replace client hooks on one request.

`requestHooks: {onRequest, onResponse, onError}` observes one logical HTTP send.
Client callbacks run before request callbacks, once across retries and redirects.
Callbacks may await work using `context.signal`; all phases share the request
deadline. Response callbacks receive the final head without its body. Request
callback failures enter `onError`; response and error callback failures do not
start another phase. A host failure is retained in `error.cause`; an error
observer failure is `error.hookError`, with its own cause. Cancellation or an
expired deadline may prevent a terminal callback.

WebSocket openings do not use hooks.

## Read a response

`response.ok` is true for status codes 200 through 299.
`response.headerValues('content-type')` returns an array of matching buffers in
wire order. Lookups ignore case, preserve duplicate values, and return copies.
Use `response.headers` for the full ordered list of fields.

`read(maximumBytes)` pulls up to 65,536 bytes; `null` means EOF. Only one reader
can be pending. `bytes(maximumBytes)`, `text(maximumBytes)` and
`json(maximumBytes)` consume the remaining body within your byte limit and
close it on completion or failure. Content stays encoded unless you pass
`contentDecoding: {mode: 'advertised', maximumDecodedBytes: 1_000_000n}` and
an `accept-encoding` header. Decoded-stream and collection limits are separate.
Headers remain unchanged; `decodedContentCodings` records the selected chain.
`response.trailers` never reads the body: its state is `pending`, `unavailable`
after failure or abandonment, or `complete` after validated EOF. Complete
`headers` retain ordered names and owned byte values, including duplicates;
an empty list means no trailers. Completion survives later close or parse errors.

To reuse storage across requests, call `const n = await response.bytesInto(buffer)`
and use `buffer.subarray(0, n)`. Supply a fixed, attached, non-shared `Buffer` or
`Uint8Array`. The remaining body is buffered up to the view's size and copied
only after success. Overflow leaves the destination untouched and closes the body.

Text is strict UTF-8 with one leading BOM removed. JSON returns `unknown` in
TypeScript; validate its shape. Parsing is synchronous and cannot be interrupted
by native deadlines. The byte limit bounds input, not parsed-object memory.
HTTP error statuses remain responses. Decode failures use `TextDecode` or
`JsonDecode`; native errors retain their codes.

## Read server-sent events

Turn an unread `200 text/event-stream` response into an async iterator:

```js
const response = await client.get('https://example.com/events', {context: 'fetch'});
const events = response.events();
try {
  for await (const event of events) console.log(event.event, event.data, event.id);
} finally { events.close(); }
```

This consumes one response without reconnecting. `retryMs` is the latest retry
delay as a `bigint`, or `null`; `lastEventId` retains the latest ID, including
ID-only blocks. Both are available on the iterator after EOF. Lines default
to 64 KiB and event blocks to 1 MiB of encoded bytes, excluding line endings.
Set `maximumLineBytes` and `maximumEventBytes` in `events(options)` to change
them; zero rejects nonempty input. Unsuitable response headers leave the body
readable. Once converted, use the event iterator instead of raw body methods.

For bounded reconnects, open a source with an exact protocol:

```js
const source = await client.eventSource('https://example.com/events', {
  protocol: 'http2', maximumReconnects: 3, idleTimeoutMs: 30_000,
});
try {
  for await (const event of source) console.log(event.data);
} finally { source.close(); }
```

The source inherits client headers, template, cookies and route. Ordered
`headers` replace matching client fields by name. They can include
`{lastEventId: 'last-event-id'}` to position the reconnect ID. Omit `headers`
to add SSE Accept/cache fields. `retryMs` reports the effective delay as a
`bigint`; `initialRetryMs` defaults to 3000 and `minimumRetryMs` sets its floor.
`limits` uses the same byte limits as `events()`. A 204 response stops the source.

Client header hooks precede source `headerHooks` on each fresh GET.
`skipClientHeaderHooks` skips inherited header hooks; managed Last-Event-ID
cannot be edited. Source `requestHooks` run client-first for each GET.
Pending hooks receive cancellation through `context.signal` and must cooperate.
`closeAsync({timeoutMs})`, async disposal and client shutdown wait for actual
callback cleanup. A timeout leaves cleanup owned; close again after it settles.
`read({signal})` pauses a read without closing its GET or callback pump; the
source-wide signal closes the source. Source callback failures retain the original
thrown value in the request error cause, under the SSE error cause.

Reads drive reconnects without prefetching. `signal` or `close()` interrupts
setup, reads and backoff. Graceful client close waits for the source; close it
to release that wait. Per-attempt `timeouts` end at the response head; use
`idleTimeoutMs` for body inactivity. Use `response.events()` when you need
ordinary request controls such as per-request context or an attempt budget.

## Download to a file

Use the response directly with `pipeline`. The same signal cancels the request
and output, including a pending native read:

```js
import { createWriteStream } from 'node:fs';
import { pipeline } from 'node:stream/promises';

const controller = new AbortController();
const response = await client.request('https://example.com/file', {
  method: 'GET', protocol: 'http2', context: 'raw',
  signal: controller.signal, timeoutMs: 30_000,
});
try {
  await pipeline(response, createWriteStream('download.bin'), {
    signal: controller.signal,
  });
} finally { response.close(); }
```

Run this while your client is open. Pipeline applies backpressure, closes an
unfinished iterator on output failure, and imposes no total byte limit. Leaving
`for await` also closes unfinished responses. Close any unused response.

## Cancellation and deadlines

`AbortSignal` interrupts setup, uploads and body reads; it remains attached
after the response head. Other multiplexed streams remain usable. Pipeline
can report `AbortError` or `AggregateError`; direct reads use `Cancelled`.
`close()` stops new requests and drains existing work, including WebSockets
and native checkpoint exports and restores. Finish or close each response
and socket while it waits. The default timeout is five seconds. A timeout
leaves them usable, and you can retry close. Use `destroy()` to cancel
network work and wait for cleanup. Both accept
`{timeoutMs}`; concurrent calls join the pending close and its timeout.

Set client/request `timeouts` with `poolAdmissionMs`, `connectMs`,
`responseHeadMs`, `readIdleMs` and `totalMs`. Omitted fields inherit; `null`
disables a limit and zero is finite. Client limits start disabled. Response-head
time includes upload; total includes body completion. Do not combine
`timeoutMs` with `timeouts.totalMs`. Total zero rejects before sending; other
zero phase timers can race ready work. Errors expose `timeoutPhase`.

## Routing and trust

`baseUrl` joins relative URLs. `additionalRoots` extends origin trust;
`additionalProxyRoots` separately extends HTTPS-proxy trust. Both use DER and
retain certificate verification. Each allows sixteen certificates up to 1 MiB
each. `route: 'proxy'` accepts HTTP(S), SOCKS4/4a and SOCKS5/5h URIs.
Use paired `proxyUsername`/`proxyPassword` for HTTP or SOCKS5, or `proxyUserId`
for SOCKS4 (up to 255 UTF-8 bytes without NUL; no password support). SOCKS4
resolves targets locally; SOCKS4a sends target names to the proxy. HTTP credentials
use Basic authentication. Proxy environment variables are ignored.

Set `route` on an HTTP request to select a route for that request, including its
redirects and retries. Omit it to use the client's route. A client configured
with a proxy can make a direct request.

```js
const response = await client.get(url, {route: {route: 'direct'}});
console.log(await response.text(64 * 1024));
```

To use a proxy for one request, pass
`{route: {route: 'proxy', proxy: 'http://127.0.0.1:8080'}}`. The inner route
object also accepts proxy credentials and uses the same fields as WebSocket
and EventSource routes. An incompatible route and protocol fail with
`UnsupportedRoute`.

Use `network: {hostOverrides: [{host: 'localhost', addresses: ['127.0.0.1']}],
localAddresses: ['127.0.0.1']}` to override local DNS and choose a source address.
TLS names and HTTP authority stay unchanged. Later overrides replace earlier
ones for the same hostname or address family. An empty address list makes that
name fail local resolution. Proxy-resolved targets ignore these overrides.
`network.interface` selects an OS interface; DNS queries are not source-bound.
Use `network: {publicOnly: true}` to admit only public IPs for new direct
connections. Proxies and custom streams are unsupported; live pools stay usable.
Network settings allow 1024 combined records/addresses and 65,536 UTF-8 bytes.

Set `network.dns` to `{kind: 'nameservers'}` to query the nameservers
configured by the operating system. To choose servers explicitly, supply
their IP addresses in order.

```js
const network = {
  dns: {kind: 'nameservers', servers: ['127.0.0.1:5353']},
  dnsCache: {minRecordTtlMs: 1000},
};
```

IPv4 and IPv6 literals default to port 53. Use brackets around an IPv6
address when adding a port, for example `'[::1]:5353'`. The resolver sends
cleartext UDP queries and retries truncated answers over TCP. It honors the
hosts file and can fall back to the OS resolver.

For encrypted DNS, pass `network.dns` with explicit bootstrap addresses:

```js
const network = {dns: {
  kind: 'https', endpoint: 'https://dns.example/query', bootstrap: ['192.0.2.53'],
  timeoutMs: 2000, maxConcurrent: 8,
}};
```

Pass `network` to the client. HTTPS uses HTTP/2. TLS uses `kind: 'tls'`,
`serverName` and IP:port bootstrap strings. Both verify identity and connect
directly, independently of application proxy/source settings, without system or
cleartext fallback. `roots` adds DNS-only DER anchors.

Enable HTTPS-record discovery for direct HTTPS origins with
`network.httpsRecordDiscovery`. Use `{}` to read the OS nameservers when the
client is created, or specify an ordered list of servers using the same
IP address and port syntax as `network.dns`.

```js
const network = {
  maxAltSvcOrigins: 64,
  httpsRecordDiscovery: {servers: ['127.0.0.1:5353']},
};
```

Discovery uses the Alt-Svc capacity and requires a profile with HTTP/1.1,
HTTP/2, and HTTP/3. Usable HTTPS records can advertise HTTP/3 for subsequent
negotiated requests. A profile configured to use HTTPS records for
Encrypted Client Hello (ECH) can also obtain its ECH configuration through
discovery. Address lookups still use the resolver chosen by `network.dns`
or the profile. Encrypted session export is unavailable on clients with
HTTPS-record discovery.

For caller DNS, use `network: {dns: resolver}` with an explicitly shared
`new DnsResolver((host, {signal}) => lookup(host, signal))`. Return
`DnsAnswer.positive(addresses, {ttlMs})` or
`DnsAnswer.negative('nxdomain', {ttlMs})` after validating the complete lookup.
TTL starts when the answer is constructed. The default lookup timeout is 2 s
with eight admitted callbacks; cancellation does not free a slot until the
callback exits. Client forks retain the resolver, including after client close.
An idle resolver lets the process or Worker exit naturally. Close clients, then
`await resolver.close()` to join callbacks explicitly. Provider closure
affects every attached client; operational callback errors retain their cause
and are never cached. Closing the provider stops new callbacks; existing pooled
connections and cached answers remain usable.

Set `network.dnsCache` to override the profile's address cache policy. For
example, this policy limits cached host names, sets a fallback TTL for
system answers, and disables negative caching.

```js
const network = {
  dnsCache: {maxEntries: 256, ttlMs: 30_000, negativeTtlMs: null},
};
```

Omit `dnsCache` to inherit the profile policy, or use `false` to disable the
cache. An object inherits each omitted setting from the profile. If the
profile has no cache policy, provide `maxEntries` and `ttlMs` to enable one.
Other settings then start with zero stale grace and no record TTL floor,
negative caching, native TTL or failed-address tracking.

All durations are finite nonnegative milliseconds, including fractional
values. `ttlMs` is the fallback lifetime for system answers without a
native TTL. `minRecordTtlMs` sets the minimum lifetime for positive answers
that carry a TTL from the nameserver resolver. Zero disables the floor.
Native Windows system TTLs and positive caller, DoH, and DoT answers keep
their own lifetimes. `staleGraceMs` allows reuse of eligible positive answers
while a refresh runs. `negativeTtlMs` sets the lifetime for failed system
lookups and caps typed negative answers. Use `null` to disable negative caching.
The cache covers addresses Phantom resolves locally for a connection,
including proxy hosts and local-DNS SOCKS targets. Host overrides bypass
it. Call `client.clearDnsCache()` to forget cached answers.

Use `systemTtl: 'firefox-windows'` to obtain native TTLs for Windows system
lookups. Other hosts use the fallback lifetime. Select `'ignore'` to use
the fallback on Windows as well.
Set `addressFailurePolicy: {maxUnusableAddresses: 64}` to track failed
addresses per cached host, or `'ignore'` to leave address order alone.

On Unix, `network: {unixSocket: '/run/service.sock'}` sends direct HTTP/1 or
HTTP/2 through that socket. The URL still supplies HTTP authority and TLS
identity. Paths are used as supplied. This transport accepts an omitted
`dnsCache` or `false`. Source/DNS overrides, proxies, discovery, and encrypted
session checkpoints are unsupported.

`serverSpkiPins` and `proxyServerSpkiPins` independently restrict origin and
HTTPS-proxy TLS to accepted leaf keys, while retaining chain and hostname
verification. Each takes 1..32 supplied `Uint8Array` values of exactly 32 bytes:
SHA-256 of the leaf certificate's DER SubjectPublicKeyInfo, not the whole
certificate or raw key. Inputs are copied during construction. Omit a policy
to leave it unset; an empty list is invalid. Origin pins reject cleartext
origins; proxy pins reject plaintext proxy routes but allow direct requests.

Use `await ClientCertificate.fromPem(chainBytes, keyBytes)` or
`fromDer([leafDer, ...chainDer], keyDer)` with an unencrypted key. Parsing runs
off the event loop after copying at most 16 MiB; DER chains allow 1..256 entries.
Set `clientCertificate` and/or ordered `clientCertificatesFor: [[origin, owner]]`
on a client; the last canonical matching origin wins. Server verification still
applies; proxies never receive the identity. Owners are immutable and reusable
across clients and forks. Checkpoints require matching receiving identities;
private keys are neither exported nor serialized.

## WebSockets

`client.websocket()` uses the client's Rust profile, route, trust and cookies.
It opens HTTP/1.1 by default. Choose `protocol: 'profile'` for the recipe's
connection policy, or an exact `http2` or `http3` transport.
Pass `route: {route: 'direct'}` or a proxy route to change this opening alone.

```js
const socket = await client.websocket('wss://example.com/events', {signal});
try {
  await socket.send('hello');
  console.log(await socket.receive());
  await socket.close();
  await socket.receive();
} finally { socket.abort(); }
```

Messages are `{type, data}` with strings for text and Buffers for binary,
ping and pong. Close events have `code` and `reason`. Async iteration also
works. Await sends for backpressure; one send and one receive may run together.
Concurrent reads or writes fail. Ping replies are automatic. `close()` flushes
a Close frame; receive its reply before aborting for graceful shutdown.
The signal and `client.destroy()` cancel the connection. Pass
`perMessageDeflate: true` to offer compression for an opening. Compression is
off by default, and the message limit also bounds decompressed data.
Rejected openings throw a `PhantomError` with `response`: the original headers
and readable HTTP body. Read it within a byte limit or call `response.close()`.

## Cookies and connections

Cookies are opt-in with `cookies: true`. Use `setCookie`, `cookieValue` and
`clearCookies`; matching uses top-level navigation semantics independently of
header templates. `closeIdleConnections()` closes idle connections;
`refreshConnections()` retires pools while active responses finish. Both retain
learned state. Clear DNS, hints, alternatives or tickets with `clearDnsCache`,
`clearClientHints`, `clearAltSvc` and `clearSessionTickets`.
`clearAltSvcRacingHistory()` resets racing decisions while retaining alternatives.

## Budgets and transfer limits

Attach a shared `new TransferControl({downloadBytes: 1_000_000n,
downloadBytesPerSecond: 100_000n})` through request `transferControl` for native
body-byte caps, pacing and `snapshot()` counters. Download caps and rates count
encoded body bytes. Limits accept safe integer numbers or `bigint` within u64;
zero caps are valid and rates must be positive. The five counters are `bigint`.
Reservations include cancelled paced chunks;
resends count again. Encoded/decoded body counts exclude transport overhead,
and decoded counts can include the binding's buffered unread remainder.

Attach one `AttemptBudget` to concurrent requests through `attemptBudget`.
It counts initial origin attempts and resends. Counts accept safe integer
numbers or `bigint` within the native platform's range. `remaining` returns a
number through `Number.MAX_SAFE_INTEGER`, then `bigint`. `tryAdmit()` charges
attempts outside Phantom and throws `AttemptBudgetExhausted` when exhausted;
Phantom already charges requests carrying that budget. Admissions are not
refunded, including when no bytes are sent. Setup/proxy negotiation are separate.

## Send a body

Replayable byte uploads are limited to 16 MiB. `file: {path, maximumBytes}`
streams a regular file once using its initial length; growth is excluded and
shrinkage fails. A required replay fails rather than rereading a one-shot file.
For streaming sources, pass `body` an `AsyncIterable<Uint8Array>`, including a
byte-mode Node `Readable`. Native demand copies at most 64 KiB per chunk.
Set `bodyLength` for a known byte count; unread suffixes are not validated.
Producers are one-shot. Cancellation and early completion call the iterator's
`return()` cooperatively. Client closure waits for cleanup within its deadline;
unresolved cleanup remains owned. An iterator cannot await its own client's close.
Upload errors expose caller failures through `cause` and `cleanupError`;
automatic formatting omits their text. Cleanup errors may settle later and
are reported by `close()`.

Use `trailers` for ordered static fields sent after a successful body; H2/H3
send their names in lowercase. `expectContinueMs` opts into waiting for 100 Continue
before sending a body, including a zero wait. It accepts exact nonnegative
safe integer numbers or u64 `bigint`; the wait counts toward existing deadlines.
A final response before the wait ends sends no upload bytes; producer cleanup
stays cooperative.
Headers and trailers together allow 256 entries/64 KiB.

`await PreparedBody.form(orderedPairs, {maximumBytes})` and
`await PreparedBody.multipart(parts, {boundary, maximumBytes})` prepare reusable
native bodies. Multipart parts use `{name, text}` or `{name, bytes}`, with optional
`filename` and `contentType`. Pass the frozen owner as `body` and put its exact
`contentType` in your ordered headers or a profile's caller slot. `byteLength` is
always bigint; the encoded limit includes multipart framing. Encoding runs on
native CPU workers and is not preemptible.

For one-shot multipart files or streams, use `multipart` instead of `body`:

```js
const response = await client.request(url, {method: 'POST', protocol: 'http1',
  context: 'raw', headers: [{name: 'Content-Type', value: Buffer.from('multipart/form-data; boundary=upload')}],
  multipart: {boundary: 'upload', maximumBytes: 1048576, parts: [
    {name: 'tag', text: 'first'}, {name: 'tag', text: 'last'},
    {name: 'file', file: {path: './image.bin', maximumBytes: 900000}, filename: 'image.bin'},
  ]}});
```

A `stream` part accepts a closeable async iterator or Node `Readable`. The
request owns all streams after validation; use each source in one request.
Only the active part is pulled, and files open on demand. Successful body EOF
awaits cooperative cleanup; `return()` on an unstarted generator need not run
its `finally`. Part/count limits and ownership rules are in `RequestOptions`.

## Capacity and errors

`maximumActiveRequests` bounds active requests, unfinished bodies, and native
checkpoint operations. The default is 32 and the range is 1..1024. Full
admission returns `Capacity`. Each Worker has an environment
with at most 128 open clients; closed clients remain charged until their work
settles. `PhantomError.code` identifies failures, with `protocol` and
`timeoutPhase` when known. Messages omit inputs, credentials and file paths.

Set `pool: {maxConcurrentHttp1RequestsPerOrigin: 4}` to override native pool
limits. Omitted fields keep the profile/core defaults. Counts are positive
safe integers; core limits also apply. Retention counts pool entries, rather
than sockets. `negotiatedSetupWaitLimitMs` accepts zero. Increasing connection
limits or shortening setup waits can make extra handshakes visible to servers.
The binding's `maximumActiveRequests` limit remains independent.

## Observe a request

Attach `diagnostics: new RequestDiagnostics({maximumEvents: 128})` and keep the
owner to call `snapshot()`, including after failure or cancellation. It returns
`null` before attachment; `response_head` means send success, not body completion.
Events keep order, bigint nanoseconds and dropped counts. Missing phases are
unobserved. Records are frozen; their ALPN/DER buffers are editable copies.
The snapshot copy limit is 16 MiB. Each owner is single-use. Secret logging
stays disabled.

## Edit a profile

```js
import { Profile } from '@byway/phantom';

const original = Profile.fromCatalog(
  'chrome-159-windows', 'navigation',
);
const document = original.describe();
document.profile.tls.session_ticket_order = 'OldestFirst';
const custom = Profile.fromDescription(document);
```

Pass `custom` as the client profile and request `context: 'profile'` to use
its attached template. `raw` omits template headers. Named contexts require
catalog ownership. `catalogId` is `null` for imports. `contexts` lists choices.

Profiles are immutable. `describe()` returns a fresh document and uses `bigint`
for large integers. Use `fromDescription()` to preserve them; ordinary
`JSON.stringify()` cannot. `exportJson()` and `Profile.importJson()` exchange
complete JSON bytes within 16 MiB and the core's schema/structural limits.
Documents can contain literal headers. Import/export errors expose redacted
`kind` and `field`. Shared buffers, accessors, cycles and unsupported values
are rejected.

Partial imports use `Profile.importJa3(text, {base: original})`, `importAkamai`,
`importJa4(text, {base: original, format: 'original'})`, `importClientHello` or
`importQuicTransport`. Results expose `profile`, `observedFields` and
`supplementedFields`. JA3/JA4 require raw descriptions, not hashes; JA4 also
accepts `format: 'sorted'`. ClientHello bytes include the four-byte handshake
header without TLS records; QUIC bytes are extension 57's payload. Missing
settings come from the explicit base.

## Redirects

Set client/request `redirectPolicy: {mode: 'limited', maximumHops: 5}` to follow
redirects; the default returns them. Add `credentialHeaders: ["x-api-key"]`
to strip custom secrets permanently when a redirect changes origin. Standard
credentials are always stripped. Request policies replace client policies;
`{mode: 'none'}` stops following. `redirectHistoryLimit: 3` retains the first
selected hops in `response.redirectHistory`, including their URLs. Later hops
increment `omittedHops`; disabled history is `null`.

For ordinary HTTP requests, use an awaited callback to decide each eligible hop:

```js
const {RedirectDecision} = require('@byway/phantom');
const response = await client.get('https://example.com/', {
  redirectPolicy: {mode: 'custom', maximumHops: 3, callback: async (attempt) => {
    return new URL(attempt.toUrl).protocol === 'https:'
      ? RedirectDecision.Follow : RedirectDecision.Stop;
  }},
});
response.close();
```

`Stop` returns the redirect response and body; `Reject` fails the request.
Thrown values are preserved. Forked and restored clients inherit the callback.
See [types](index.d.ts) for immutable hop metadata and cancellation. Dedicated
`eventSource()` inherits this policy; its `redirectPolicy` replaces it for every
GET, including reconnects. WebSocket openings do not use this policy.

## Retries

Caller retries default to disabled. Set
`retryPolicy: {statusRetry: {statuses: [503], maximum: 2, delayMs: 100}}` on a
client or request. Request policies replace the whole policy; `{}` disables it.
Connection retries, replay controls, capped backoff, jitter and bounded
`Retry-After` use the same core policies; see [types](index.d.ts).
All attempts share deadlines and `AttemptBudget`. Core replay and credential
rules apply; one-shot files cannot be resent with their body.

## Share session state

Use `const worker = client.fork({cookies: true, tickets: true})` for independent
pools with selected live state. Close each client. Selectors are `cookies`,
`dns`, `clientHints`, `discovery` and `tickets`, all false by default. Selected
learning, expiry and clearing are shared; other state starts empty. Sharing does
not enable disabled features. Profile, routes, trust and timeouts are retained.
Admission and shutdown stay independent. You can fork a closed source into an
open client. Shared tickets remain single-use.

## Standalone state transfer

`client.exportCookies()` and `client.exportAltSvc()` return readonly entry arrays:
`null` means disabled, while `[]` means enabled and empty. Enable cookies with
`cookies: true` and direct Alt-Svc with `network: {maxAltSvcOrigins: 64}`.
Import with `client.importCookies(entries)` or `client.importAltSvc(entries)`.
These typed arrays contain plaintext private state; treat cookie values as
credentials. Imports validate every entry before mutation, retain existing
cookies/origins, and preserve core expiry, capacity and ordering rules.
Alt-Svc transfers direct alternatives only, without granting validation or trust.

For example, `receiver.importCookies(source.exportCookies() ?? [])` transfers
cookies into an enabled receiver. `expiresAtNanoseconds` is a signed Unix
nanosecond `bigint` (`null` for session cookies). Core cookie storage and both
exports round expiry down to whole seconds; Alt-Svc import retains the supplied
precision. Inputs that overflow or lose host clock precision are rejected.
Arrays admit at most 16384 cookies or 32768 alternatives and 32 MiB
of aggregate UTF-8 field text. Rejections use `CookieSnapshot`/`AltSvcSnapshot`
error codes with `kind` and, for core entry validation, zero-based `entryIndex`.

Use `await receiver.importSessionTickets(await source.exportSessionTickets(key),
key, {receivingRoutes: [{route: 'direct'}]})` for encrypted ticket-only transfer.
Use a random 32-byte key kept separately; snapshots admit at most 16 MiB and
receiving routes at most 256 entries and 64 KiB of aggregate UTF-8 proxy URI,
credential and SOCKS4 user-ID text. Export does not consume source tickets.
The selected client default route and live owners are considered implicitly;
supply additional request-only routes through `receivingRoutes`.
Authentication, expiry, profile, route, protocol and certificate-policy checks
remain in Rust; matching ticket owners are replaced atomically. This transfers
no cookies, configuration or live connections and promises no cross-version
format compatibility. Ticket failures have code `SessionTickets` and `kind`.
CPU work runs off the event loop and cannot be preempted by closing the client;
an accepted import can finish after cancellation, and shutdown waits for admitted
work within its deadline.

## Encrypted session checkpoints

Use `const bytes = await client.exportSession(key)` with a random 32-byte key;
keep the key separately. `await client.restoreSession(bytes, key)` returns
independent state and pools without changing the receiving client. Checkpoints
are limited to 32 MiB. Optional `receivingRoutes` validate request-only ticket
routes, with the same 256-entry/64-KiB text bound; profile, trust and default
route must match. Cookies, direct Alt-Svc and
TLS tickets use core persistence rules; this is not serialized configuration.
Checkpoint CPU work runs off the event loop and continues if shutdown times
out. Each export or restore takes one `maximumActiveRequests` slot.
New checkpoint calls during native shutdown fail with `ShutdownInProgress`.
After native shutdown settles, the same client can export and restore
whenever a slot is free.
A restore admitted before shutdown can finish with an independent open
client. Close that client separately.

For caller-owned storage, implement `SessionStore.load(name, {signal})` returning
encrypted bytes or `null` for absence, and `save(name, snapshot, {signal})`.
The backend never receives the key. For example:

```js
await client.saveSession(store, 'job/session', key, {timeoutMs: 5000, signal});
const restored = await client.loadSession(store, 'job/session', key, {
  timeoutMs: 5000, signal, receivingRoutes: [{route: 'direct'}],
});
```

Names must be nonempty, at most 256 UTF-8 bytes, with no control characters.
Backends must bound reads to 32 MiB before collection, own bounded admission and
write durability, and honor the supplied signal. Backend errors have code
`SessionStorage`, kind `backend`, and retain the original `cause`; absence is
only `null`. A positive `timeoutMs` (at most 2147483647) covers every stage using
one deadline. Abort/expiry promptly rejects a pending backend call, observing
its eventual rejection; an accepted external write may still finish. Encoding
and restoration cannot be interrupted: cancellation is checked after they
settle, and a late restored client is destroyed before delivery. Close each
returned client. No persistence occurs automatically.

## Next

From the repository root, build and run the loopback tests and type checks with
the independent HTTP/3 peer setup:

```sh
scripts/dev/with-cargo-lock.sh scripts/dev/check-node-binding.sh
```

See the [Rust API](https://docs.rs/phantom-http) for underlying behavior.
