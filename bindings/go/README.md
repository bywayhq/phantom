# Phantom for Go

Make concurrent requests with reusable native connection pools and explicit
browser profiles. Response bodies implement `io.ReadCloser`.

```go
package example

import (
    "context"
    "time"

    phantom "github.com/bywayhq/phantom/bindings/go"
)

func example(ctx context.Context) error {
    client, err := phantom.NewBrowserWithConfig("chrome-159-windows", phantom.Config{
        Timeout: 30 * time.Second,
    })
    if err != nil { return err }
    defer client.Close()

    for _, url := range []string{"https://example.com/", "https://example.com/next"} {
        if _, err := fetch(ctx, client, url); err != nil { return err }
    }
    return nil
}

func fetch(ctx context.Context, client *phantom.Client, url string) ([]byte, error) {
    response, err := client.Do(ctx, phantom.NewGetRequest(url))
    if err != nil { return nil, err }
    return response.Body.ReadAll(1024 * 1024)
}
```

This example uses Chrome's Windows settings. Choose other profiles from the
[catalog](../../crates/phantom-profile/catalog/profiles.json). Keep the client
open for later requests and call `Do` from any goroutine. The navigation context
supplies page-load headers for each request.

Use `NewRequest(method, url)` for other methods. `Do` validates the method and
URL. Its `ctx` controls cancellation. Set `Request.Context` to select a different
header template for one send.

```go
request := phantom.NewGetRequest("https://example.com/api")
request.Context = phantom.ContextFetch
request.Headers = []phantom.Header{{Name: "Referer", Value: []byte("https://example.com/")}}
response, err := client.Do(ctx, request)
if err != nil { return err }
defer response.Body.Close()
```

`response.Header("Content-Type")` returns a copy of the first matching value
as bytes. An absent field returns nil and an empty field returns an empty slice.
`response.HeaderValues("Set-Cookie")` copies every matching value in order.
Both lookups ignore ASCII case.

The same client keeps its connections and session. An empty request context
inherits the client default; `"raw"` omits the template for that request.
Available contexts are `"navigation"`, `"fetch"`, `"fetchNoStore"`, `"fetchUpload"`,
`"script"`, `"stylesheet"`, `"image"` and `"font"`, depending on the profile.
Supply required fields such as `Referer` and `Origin` in `Request.Headers`.
Unavailable contexts return a `request_template` error before sending.

`CatalogProfileIDs` lists installed recipes. `NewBrowser(selector)` attaches
the selected recipe's declared default on a negotiated client. Use
`NewBrowserWithConfig(selector, config)` to keep those defaults while setting
timeouts, routing, trust, or any other client option. Leave `Profile` and
`ProfileSettings` unset because the selector supplies the recipe. Set
`Config.Protocol` for an exact protocol, or `Config.Context` for an available
named context. Set `Config.Context` to `"raw"` to omit the template.

```go
profile, err := phantom.NewDerivedProfile("chrome-159-windows", phantom.ProfileOverrides{
    TLS: phantom.TLSOverrides{CloseNotify: new(false)},
})
if err != nil { return err }
defer profile.Close()

client, err := profile.NewClient(phantom.Config{Timeout: 30 * time.Second})
if err != nil { return err }
defer client.Close()
```

`NewDerivedProfile` keeps the recipe's default template. Omitted settings
inherit, supplied lists replace the full list in order, and `DisableHTTP3: true`
clears the HTTP/3 settings. `profile.NewClient` negotiates the protocol by default.
Set `Context: phantom.ContextRaw` to omit the template.

For other edits, use `NewCustomProfile(ProfileDeclaration{...})` with a base,
an explicit context and nested override maps. Omitting the declaration context
attaches no template. `profile.Inspect()` reports the resolved base ID and required
caller headers by context and protocol.

## Edit headers before sending

Set `Config.HeaderHooks` for shared behavior, or `Request.HeaderHooks` for one
send:

```go
HeaderHooks: []phantom.HeaderHook{func(ctx context.Context, h *phantom.HeaderHookContext) error {
    token, err := credentials.Token(ctx)
    if err != nil { return err }
    return h.Set(phantom.Header{
        Name: "Authorization", Value: []byte("Bearer " + token), Sensitive: true,
    })
}},
```

Here `credentials` is your token provider. Check `h.URL()` before adding secrets.
Client hooks run first, then request hooks, once per `Do` or `Events`. Retries
and redirects reuse their result. Cross-origin redirects still strip registered
credentials.

Set `Request.SkipClientHeaderHooks` to `true` to skip the client's header hooks
for one `Do` or `Events` call. Any `Request.HeaderHooks` still run, and logical
observers retain their usual order.

Use `RequestHooks{OnRequest: ..., OnResponse: ..., OnError: ...}` on `Config`
or `Request` to observe a logical send without reading its body. Client
observers run first. Retries and redirects share one invocation per phase;
EventSource invokes observers for each fresh GET. Callbacks receive immutable
metadata and share the total deadline. Original callback errors remain available
through `errors.Is` and `errors.As`.

Hooks see ordered caller headers and prepared-body fields. Templates and cookie
storage supply their fields afterward. `Headers()` returns a copy; use `Append`,
`Set` and `Remove` during the callback to change fields.

`Do` and `Events` run hooks on the calling goroutine. Hooks must honor their
context. The total
request timeout includes them. A hook that ignores cancellation holds the
request and graceful shutdown until it returns. Callback errors remain available
through `errors.Is` and `errors.As`; messages omit their contents. WebSocket
openings do not run header hooks.

## Use encrypted DNS

Set `Config.Network.DNS` once for the client:

```go
Network: &phantom.NetworkOptions{DNS: &phantom.DNSOverHTTPS{
    Endpoint: "https://dns.example/dns-query",
    Bootstrap: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
    LookupTimeout: 5 * time.Second, MaxConcurrent: 16,
}},
```

Import `net/netip` and supply your resolver's endpoint and bootstrap addresses.
`DNSOverTLS` takes a `ServerName` and `[]netip.AddrPort` bootstrap instead.
Both use verified direct connections with separate `AdditionalRootsDER` trust.
DoH requires HTTP/2; neither resolver follows redirects or falls back to system
DNS. Application proxies keep their own DNS boundary. Host overrides bypass
lookups. `DisableDNSCache` disables address caching; otherwise DNS TTLs apply.

For caller DNS, attach a shared `DNSResolver` created with
`NewDNSResolver(func(context.Context, string) (DNSAnswer, error), options)`.
Return `PositiveDNSAnswer(ips, ttl)` or `NegativeDNSAnswer(DNSNXDomain, ttl)`.
Answers keep their construction-time TTL. Defaults bound lookups to two seconds
and eight callbacks. Errors preserve `errors.Is`; there is no fallback. Close
clients first, then call the resolver's `CloseContext`. It waits for callbacks to
return even after timeout; cancelling that wait keeps cleanup owned.

## Read server-sent events

Use the same request options for an event-stream response, including POST bodies:

```go
response, err := client.Events(ctx, phantom.Request{
    Method: "GET", URL: "https://example.com/events", Context: "fetch",
    Headers: []phantom.Header{{Name: "Referer", Value: []byte("https://example.com/")}},
}, nil)
if err != nil { return err }
defer response.Events.Close()
for {
    event, err := response.Events.Next()
    if err == io.EOF { break }
    if err != nil { return err }
    fmt.Println(event.Data)
}
```

Import `io` and `fmt` for this example. Reads use Rust's SSE decoder and stop
when `ctx` is cancelled. Nil limits allow 64 KiB lines and 1 MiB event blocks;
pass `SSELimits` to change them, up to 1 MiB and 8 MiB. Explicit zero rejects
nonempty input. `LastEventID` and `RetryMilliseconds` expose committed state.

For a reconnecting GET, use `client.EventSource(ctx, url,
EventSourceOptions{Protocol: "h2"})`, then `source.Next(ctx)`. Close the
source when finished. Each read has its own context; cancelling a read preserves
the source and its pending hook. Client hooks run before `HeaderHooks` on each
fresh GET; `SkipClientHeaderHooks` skips inherited header hooks. `CloseContext`
waits for hook cleanup. `Headers` can position the managed ID with `LastEventID`.
`IdleTimeout`, retry controls and `MaxReconnects` govern reconnects. Phase
`Timeouts` end at each response head; use `IdleTimeout` instead of `ReadIdle`.
Graceful client shutdown waits for open sources. Use `Client.Events` for an
ordinary request, including bodies, contexts and attempt budgets.

Both APIs require a matching native payload. Older payloads return
`native_sse_unavailable` or `native_event_source_unavailable` before sending.

## Install

Fetch the module from a Go 1.26 or newer project:

```sh
go get github.com/bywayhq/phantom/bindings/go@v0.8.1
```

Download the matching native archive from the
[Go bindings release](https://github.com/bywayhq/phantom/releases/tag/bindings/go/v0.8.1).
Verify its checksum, extract it, and set `PHANTOM_GO_LIBRARY` to the absolute
path of the native library in `lib/`. The bundled `module/` is available for
local installation when you cannot fetch the tag.

The v0.8.1 downloads cover Windows x64 MSVC, Linux x64 GNU and macOS arm64.
Candidates built from later source also cover Linux arm64 GNU and macOS x64.
Alpine and other musl systems are not supported: the module loads its library
without cgo, which needs GNU libc. Check the
receipt for source, checksums and tested hosts. Windows needs the x64 Visual C++
v14 runtime at least as recent as the recorded build tools; runtime DLLs are
not bundled. Keep the included notices when redistributing.

## Build from source

Source builds require Go 1.26, Rust 1.88+ and the repository's
[native build tools](../../crates/phantom/src/docs/getting-started.md#install-the-build-tools).
Build from the repository root:

```sh
scripts/dev/with-cargo-lock.sh cargo build -p phantom-go --locked
```

From your application's module, select this local binding checkout:

```sh
go mod edit -replace=github.com/bywayhq/phantom/bindings/go=/absolute/path/phantom/bindings/go
go mod edit -require=github.com/bywayhq/phantom/bindings/go@v0.0.0
```

Set `PHANTOM_GO_LIBRARY` to the native library's absolute path, or place it
beside your executable. Use `phantom_go.dll` on Windows, `libphantom_go.so`
on Linux, or `libphantom_go.dylib` on macOS. Go builds do not need cgo or a
C compiler. The native library remains loaded for the process lifetime.

Phantom checks its ABI and package version once, before creating native
resources. A mismatch returns `*Error` with `Kind` `native_abi_mismatch` or
`native_version_mismatch`. Install the matching library and restart the process.
Set `PHANTOM_GO_LIBRARY` before the first native operation.

## Request settings

`Config.Protocol` accepts `h1`, `h2`, `h3` or `negotiated`. Set
`Request.Protocol` to any of those values to override the client default for one
`Do` or `Events` call. An empty value inherits the client setting. The selected
profile must support the requested protocol, and the route must be able to carry
it. Direct H2 with an HTTP URL uses cleartext prior knowledge. Add
`Context: "navigation"` or `"fetch"` for the catalog's template. An empty context
uses caller headers only.

Headers are ordered `[]Header` values, including duplicates. Names and byte
values retain template placement rules; use lowercase caller names for H2/H3.
`Sensitive` requests never-indexed compression, subject to cookie policy.
`Request.Trailers` retains the same order and spelling after the body. H1 uses
chunked coding; H2/H3 names must be lowercase. `Request.ExpectContinue` opts into
waiting for `100 Continue` after sending the head. Supply a nonnegative
`*time.Duration`; nil disables it, and zero sends without waiting. A final
response received while waiting suppresses body transmission. Existing upload
prefetch can still occur.

## Read a response

`Response.Headers` retains received order, raw bytes and `Sensitive` markers.
A false marker can mean the protocol decoder did not retain it. HTTP error
statuses remain responses; inspect `Status` before consuming the body.

`Body.ReadAll(maximum)` collects within your limit and closes the body on
success or failure. It batches up to 256 KiB per native read when the library
supports it. To stream to a writer, use the standard `io.Copy`:

```go
func download(ctx context.Context, client *phantom.Client, url string, out io.Writer) error {
    response, err := client.Do(ctx, phantom.Request{Method: "GET", URL: url})
    if err != nil { return err }
    defer response.Body.Close()
    _, err = io.Copy(out, response.Body)
    return err
}
```

Add `io` to your imports. Copying imposes no total download limit.
`Body.Read` pulls up to 64 KiB at a time. Content stays encoded unless you set
`Request.ContentDecoding = phantom.AdvertisedDecoding(limit)` and supply
`Accept-Encoding`. The decoded-stream limit and collection limit are separate.
`DecodedContentCodings` records the selected chain; headers remain unchanged.
EOF, read errors and `Close` release the native body. Concurrent reads are
serialized.

`Response.Trailers()` returns an owned ordered snapshot: pending until observed
validated EOF, complete (possibly empty) after EOF, or unavailable after early
close/body failure. It never drains and survives close; projection exceeding the
256 KiB native JSON reply limit returns an error.

## Send a body

Byte uploads use replayable `Request.Body`, limited to 8 MiB.

Use `PrepareForm(fields, maximumBytes)` for ordered form fields, or
`PrepareMultipart(parts, boundary, maximumBytes)` for text and byte parts.
Set `Request.PreparedBody` and place its `ContentType()` in your headers,
unless your template provides a matching slot. Duplicate fields stay ordered.
Close the prepared body after use; attached requests retain their bytes.
Prepared bodies keep the 8 MiB body and 64 KiB metadata-command limits.
At most 64 prepared bodies may be open; `Close` releases that capacity.

For larger uploads, set `Request.Upload` to an `io.ReadCloser`, such as an open
file. `Do` takes ownership and closes it once, including on validation failure.
Its `Close` must unblock a concurrent `Read`. Set `UploadLength` for an exact
byte count, or leave it nil for unknown length. Unread suffixes are not validated.
Streaming uses bounded chunks and cannot be combined with `Body`. A reader is
one-shot; retries cannot reopen it. Cancellation and the total deadline remain
active after an early response.

Use `Request.Multipart = &StreamingMultipart{Boundary: "upload",
MaximumBytes: maximum, Parts: []MultipartPart{MultipartText("tag", "value"),
MultipartReader("file", file).WithFilename("input.bin")}}` for ordered streaming
multipart. Place its `ContentType()` explicitly as above. The encoded length is
unknown; the maximum includes framing. At most 1024 parts use one upload handle
and one active reader with a 64 KiB source chunk. Count rejection leaves readers
caller-owned; otherwise `Do` closes active and unstarted readers once, even on
validation failure. `Close` must unblock `Read`. Do not reuse readers. Text/byte
fields retain the 8 MiB binary-input limit; metadata retains 64 KiB. Readers stream
up to the encoded maximum. Streaming multipart is one-shot, exclusive with
other body options, and cannot be used with `PrepareMultipart`.

## Observe a request

Create an observer with `NewRequestDiagnostics(128)` and check its error. Set
`Request.Diagnostics` and retain the owner to call `Snapshot()`, including after
send failure. Each owner is single-use.
Snapshots distinguish response headers from body completion and keep unavailable
phases absent. Timings are exact monotonic offsets, with connection and TLS facts
on connection-use events. Oversized snapshots fail explicitly; `Close` releases
the observer handle without cancelling the request.

## Cancellation and shutdown

Keep `ctx` alive through body EOF or close. Cancelling it interrupts setup,
uploads and later reads without cancelling another multiplexed response.
Errors from context cancellation are Go's context errors.

`Shutdown(ctx)` closes admission and waits for active work. Close unused bodies
first. Cancelling the wait leaves admission closed. Retry `Shutdown` to resume
waiting; another active shutdown wait returns `shutdown_in_progress`. `Close`
waits up to five seconds. Use explicit shutdown; finalizers provide eventual
handle cleanup.

`CloseIdleConnections(ctx)` retires idle connections. `RefreshConnections(ctx)`
retires pools while active work finishes. Both retain learned state; cancellation
can leave some pools unvisited. Use `ClearSessionTickets`, `ClearDNSCache`,
`ClearClientHints`, `ClearAltSvc` or `ClearAltSvcRacingHistory` to clear state.

## Routing and trust

`Config.BaseURL` joins relative request URLs; a trailing slash appends to its
directory. Routing defaults to direct, and `Proxy` selects HTTP(S), SOCKS4(a)
or SOCKS5(h). Set `ProxyCredentials` for HTTP Basic or SOCKS5 username/password
auth, separately from the URI.
`AdditionalRootsDER` and `ProxyAdditionalRootsDER` separately extend origin
and HTTPS-proxy trust while retaining certificate verification.

Set `Config.ProxyFromEnvironment` to read `HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`, and `NO_PROXY` once at client creation. Lowercase names take
precedence. A matching `NO_PROXY` rule selects direct routing before the
scheme-specific proxy or `ALL_PROXY`. When `REQUEST_METHOD` is present, the
uppercase `HTTP_PROXY` setting is ignored. Explicit client and request routes
take precedence, and each redirect resolves the route for its destination.
An older native library returns `native_environment_proxy_unavailable` when
the option is enabled. Session checkpoints are unavailable on clients with
environment proxy routing enabled.
[Environment proxy parsing rules](../../crates/phantom/src/environment_proxy.rs).

Set `ProxyProtocol: phantom.ProxyHTTP2` with an explicit `https://` proxy
URL to speak HTTP/2 to the proxy. This option is available in `Config`,
`Request`, `EventSourceOptions`, and `WebSocketOptions`. A nil proxy override
with an empty `ProxyProtocol` inherits the configured route. An explicit
proxy URL with an empty `ProxyProtocol` uses the default proxy transport.

```go
client, err := phantom.New(phantom.Config{
    Profile:       profile,
    Protocol:      "negotiated",
    Proxy:         "https://proxy.example:8443",
    ProxyProtocol: phantom.ProxyHTTP2,
})
```

The selected profile must support HTTP/2 and offer `h2` in ALPN. The proxy
must select `h2`. For `https://` origins, Phantom opens an HTTP/2 CONNECT
stream and uses the selected HTTP/1 or HTTP/2 origin protocol inside it.
For `http://` origins, exact `h2` and `negotiated` use HTTP/2 forwarding.
Exact `h1` on plain HTTP and exact `h3` are unsupported over this route.
Set `ProxyCredentials` for HTTP Basic authentication. An older paired library
returns `native_proxy_protocol_unavailable` when HTTP/2 proxy transport is
explicitly selected.

`Request.Proxy` overrides the route for one `Do` or `Events` call. Nil inherits
the client route and a pointer to an empty string selects direct routing. Set
`Request.ProxyCredentials` only with an explicit proxy URL on that request.
The override applies across redirects and retries for the same request. The
client's trust and connection-pooling policies still apply.

```go
direct := ""
response, err := client.Do(ctx, phantom.Request{
    Method:   "GET",
    URL:      "https://example.com/",
    Protocol: "h2",
    Proxy:    &direct,
})
if err != nil {
    return err
}
defer response.Body.Close()
```

Request protocol and proxy overrides require a native library with request
options support. A paired library from before this feature returns
`native_request_options_unavailable` when an override is set.

### Custom CONNECT headers

Set `ConnectHeaders` with an explicit `http://` or `https://` proxy. A nil
slice uses the profile's CONNECT fields. A supplied slice replaces the whole
template and must include one `ConnectAuthority` slot. When Basic or Digest
credentials are configured, include one `ConnectProxyAuthorization` slot.
With sequential setup, the proxy's challenge triggers the initial
authorization.

```go
client, err := phantom.New(phantom.Config{
    Profile:  profile,
    Protocol: "negotiated",
    Proxy:    "https://proxy.example:8443",
    ProxyCredentials: &phantom.ProxyCredentials{
        Username: username,
        Password: password,
    },
    ConnectHeaders: []phantom.ConnectHeader{
        phantom.ConnectField(phantom.Header{Name: "X-Proxy-Region", Value: []byte("west")}),
        phantom.ConnectAuthority("Host"),
        phantom.ConnectProxyAuthorization("Proxy-Authorization"),
    },
})
```

Literal fields preserve duplicates and byte values. HTTP/1.1 preserves
field order and name casing. With `ProxyProtocol: phantom.ProxyHTTP2`, the
authority slot becomes `:authority`, and regular field names are lowercase.
Mark sensitive fields with `Header.Sensitive` for never-indexed HTTP/2
encoding. The template applies only to classic CONNECT. Forwarded HTTP
requests and requests inside the tunnel use their own headers.
[HTTP CONNECT](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6),
[HTTP/2 CONNECT](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.5).

`Request`, `EventSourceOptions`, and `WebSocketOptions` accept the same
option alongside an explicit proxy override. An older paired native library
returns `native_connect_headers_unavailable` when the option is set.

### CONNECT tunnel strategy

The default `ConnectSequential` waits for the proxy to accept CONNECT before
starting TLS with the origin. Set `ConnectStrategy: phantom.ConnectSpeculativeTLS`
only with a proxy that accepts and buffers tunnel bytes before responding to
CONNECT. This sends the origin's first TLS write with CONNECT for HTTPS and
`wss://` origins. The proxy connection uses HTTP/1.1, over either TCP or TLS.
Plain HTTP forwarding and `ws://` use their usual setup. [HTTP CONNECT](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6).

```go
client, err := phantom.New(phantom.Config{
    Profile:         profile,
    Protocol:        "negotiated",
    Proxy:           "https://proxy.example:8443",
    ConnectStrategy: phantom.ConnectSpeculativeTLS,
})
```

Speculative CONNECT sends configured Basic credentials on the first attempt
and closes a rejected tunnel without an authentication retry. An
`https://` proxy protects those credentials in transit. Origin TLS
verification still applies. HTTP/2 proxy transport, Digest authentication,
and CONNECT-UDP cannot be combined with speculative TLS.

`Request`, `EventSourceOptions`, and `WebSocketOptions` accept the same
strategy alongside an explicit proxy override. An opening that inherits the
client route also inherits its strategy. An explicit HTTP or HTTPS proxy
override uses sequential setup by default. A paired native library without
this capability returns `native_connect_strategy_unavailable` when
speculative TLS is selected.

### Digest proxy authentication

Set `ProxyDigestCredentials` with an explicit `http://` or `https://` proxy.
The option works with client defaults, `Do`, `Events`, EventSource, and
WebSocket route overrides. For HTTP/2 to an HTTPS proxy, also set
`ProxyProtocol: phantom.ProxyHTTP2`.

```go
client, err := phantom.New(phantom.Config{
    Profile:  profile,
    Protocol: "negotiated",
    Proxy:    "https://proxy.example:8443",
    ProxyDigestCredentials: &phantom.ProxyDigestCredentials{
        Username: username,
        Password: password,
    },
})
```

Digest responds to the proxy's challenge and accepts SHA-2 algorithms by
default. Set `AllowLegacyMD5` only for a proxy that requires legacy MD5.
`ProxyDigestCredentials` is exclusive with `ProxyCredentials` and
`ConnectUDP`. A paired library without this capability returns
`native_proxy_digest_unavailable`. [HTTP Digest proxy authentication](https://www.rfc-editor.org/rfc/rfc7616.html#section-3.8).

### CONNECT-UDP

Set `ConnectUDP` to a `*ConnectUDPProxy` with an HTTPS URI template that
contains `{target_host}` and `{target_port}`. For example, this client sends
HTTPS requests over HTTP/3 through an HTTP/2 CONNECT-UDP proxy.

```go
client, err := phantom.New(phantom.Config{
    Profile:  profile,
    Protocol: "h3",
    ConnectUDP: &phantom.ConnectUDPProxy{
        Template:  "https://proxy.example/.well-known/masque/udp/{target_host}/{target_port}/",
        Transport: phantom.ConnectUDPHTTP2,
    },
})
```

An empty `Transport` selects HTTP/3 for the outer proxy connection. The
explicit choices are `ConnectUDPHTTP1`, `ConnectUDPHTTP2`, and
`ConnectUDPHTTP3`. The selected profile and peer must support the chosen
transport. The HTTP/2 leg requires extended CONNECT support. The HTTP/3 leg
requires a profile with `http3.request.extended_connect_pseudo_header_order`.
For a recipe that omits it, a sparse profile can supply the order `Method`,
`Protocol`, `Scheme`, `Authority`, `Path`.
Set `ConnectUDPProxy.Credentials` for challenge-driven HTTP Basic authentication.
Use the existing proxy roots and pins for the proxy's TLS identity and the
origin roots and pins for the destination's identity.

`Request`, `EventSourceOptions`, and `WebSocketOptions` also accept
`ConnectUDP`. Select exact `h3` for the request or opening. A route can use
one of `ConnectUDP` or `Proxy`. Each explicit CONNECT-UDP override creates its
own proxy route. Set it on `Config` to share the route across requests.
Published libraries without the CONNECT-UDP capability return
`native_connect_udp_unavailable` when the option is set.

`Config.Network` selects ordered `HostOverrides` (host plus `[]netip.Addr`),
`LocalAddresses` and an optional `Interface`. Overrides retain the original
host for TLS and HTTP; the last duplicate wins, and an empty address list fails
resolution. Source bindings never fall back to unbound sockets of another family.
On Unix, set `NetworkOptions.UnixSocket` to a socket path for direct HTTP/1 or
HTTP/2, retaining the URL's HTTP and verified TLS identity. Use an absolute path;
host overrides, source bindings, proxies, HTTP/3 and session checkpoints are
unsupported with this transport. Windows returns `unsupported_platform`.
For a caller-owned stream, set `Config.DialContext` to a function with the same
signature as `net.Dialer.DialContext`. Return plaintext `net.Conn`; Phantom
retains TLS and pooling. Forks have independent pools and shutdown. Honor
cancellation and let `Close` unblock reads and writes. This direct TCP path has
the same route restrictions as Unix sockets and requires a matching native payload.
`ServerSPKIPins` and `ProxyServerSPKIPins` add separate origin/proxy policies.
Supply one to 32 `[32]byte` SHA-256 digests of the leaf DER SubjectPublicKeyInfo;
normal certificate and hostname verification still apply. Nil omits a policy;
a non-nil empty slice is invalid. Proxy pins require TLS when a proxy is used,
while direct routes remain usable.

`ParseClientCertificatePEM(chain, key)` or `ParseClientCertificateDER(chain, key)`
creates an immutable client identity from bytes, without file I/O. Set
`Config.ClientCertificate` and optional ordered `ClientCertificatesFor` overrides;
normal server verification remains enabled. Close the owner after constructing
clients; their identities remain valid. Parsing allows 8 MiB aggregate input,
1..256 DER certificates and 64 open owners; configuration allows 256 origin
mappings within its 64 KiB command. Keys must be unencrypted.

### HTTPS proxy client certificates

Set `ProxyClientCertificate` with an explicit `https://` proxy to present a
parsed identity when the proxy requests TLS client authentication. Both
HTTP/1.1 and `ProxyProtocol: phantom.ProxyHTTP2` use the certificate. The
proxy's roots and pins govern server verification on that connection.
`ClientCertificate` and `ClientCertificatesFor` independently select the
identity presented inside a tunnel. [TLS client authentication](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.3.2).

```go
proxyCert, err := phantom.ParseClientCertificatePEM(proxyChain, proxyKey)
if err != nil {
    return err
}
defer proxyCert.Close()

client, err := phantom.New(phantom.Config{
    Profile:                profile,
    Protocol:               "negotiated",
    Proxy:                  "https://proxy.example:8443",
    ProxyClientCertificate: proxyCert,
})
if err != nil {
    return err
}
defer client.Close()
```

Close a configured certificate owner after `New` returns. Keep the owner
open while submitting request, event stream, or WebSocket overrides with
`ProxyClientCertificate` and an explicit HTTPS proxy. Proxy mTLS requires
an ordinary HTTPS proxy. Older native libraries return
`native_proxy_client_certificate_unavailable` when the option is set.

## Cookies and checkpoints

Cookies are enabled unless `DisableCookies` is set. Use `SetCookie`,
`CookiesForURL` and `ClearCookies`. Matching uses top-level navigation semantics,
independently of the header template.

Use `ExportCookies(ctx)` / `ImportCookies(ctx, snapshot)` for typed cookie
entries, or `ExportAltSvc(ctx)` / `ImportAltSvc(ctx, snapshot)` for direct-route
HTTP/3 alternatives. Snapshots distinguish disabled stores from enabled empty
ones. Enable alternatives with `NetworkOptions.MaxAltSvcOrigins`.
Imports validate every entry before merging; existing state takes precedence.
Cookie order and attributes survive. Exports round expiry down to whole seconds.
`StateTransferError` identifies the category and rejected entry when available.
Keep cookie snapshots private: they contain credentials.

`ExportSessionTickets(ctx, key)` and
`ImportSessionTickets(ctx, bytes, key, receivingRoutes)` transfer encrypted TLS
state alone. The random `[32]byte` key stays separate from the ciphertext.
The receiving client checks profile, trust, route and expiry before import.
These calls use native blocking workers. Cancellation discards late results;
it cannot roll back an import that already committed. Shutdown waits for actual
work completion. Transfers allow 16,384 cookies, 32,768 alternatives and 32 MiB
of text; encrypted tickets allow 16 MiB.

`ExportSession(ctx, key)` returns encrypted checkpoint bytes; `key` is a secret
random `[32]byte`. `RestoreSession(ctx, bytes, key, receivingRoutes)` returns
independent pools using the receiver's compatible settings, never changing it.
Checkpoints contain enabled cookies, direct Alt-Svc and TLS tickets, within
32 MiB. Address DNS, client hints and racing history start empty.
`SessionRoute{}` means direct. Its proxy fields follow `Config` rules.
Include `ProxyProtocol: phantom.ProxyHTTP2` for a request-only HTTP/2 proxy
route when restoring a checkpoint or importing tickets. The proxy transport
is part of the route identity. Include the same `SessionRoute.ConnectHeaders`
for an explicit CONNECT template, including field order and sensitivity.
For a speculative route, also set `SessionRoute.ConnectStrategy` to
`ConnectSpeculativeTLS`. For proxy mTLS, set
`SessionRoute.ProxyClientCertificate` to an owner with the same ordered
certificate chain. `SessionRoute.ConnectUDP` supplies the
CONNECT-UDP template, transport and credentials for matching an imported
ticket route. Use a configured default for a reusable CONNECT-UDP route.
For Digest-authenticated routes, `SessionRoute.ProxyDigestCredentials` must
match the credentials and algorithm policy used to create the tickets.
Ticket export requires populated ticket stores for credentialed routes. Plain
HTTP forwarding over an HTTPS proxy can leave the origin store empty and return
`session_ticket_unsupported`. Full checkpoint export requires a default route
without configured proxy credentials. Expiry, capacity and isolation are
checked on restore. `SessionSnapshotError`
retains the typed core kind and wraps `*Error`; unsupported state is rejected.
These CPU-only calls cannot be preempted once running; context cancellation
discards any unpublished result. Configuration and file I/O are not serialized.

Implement `SessionStore.Load(ctx, name) ([]byte, error)` and
`Save(ctx, name, snapshot) error` to store these encrypted bytes. A nil slice
means absence; other read failures must return errors. The backend never receives
the key. Use the same bounded context through encoding, storage and restore:

```go
err := client.SaveSession(ctx, store, "job/session", key)
restored, err := client.LoadSession(ctx, store, "job/session", key, []phantom.SessionRoute{{}})
```

Names must be nonempty, at most 256 UTF-8 bytes, with no control characters.
Backends must cap reads at 32 MiB before collection, bound admission, honor `ctx`
and define their own write ordering/durability. `SessionStorageError.Unwrap`
retains backend errors; checkpoint and context errors keep their existing types.
Already-running CPU work and blocking backends cannot be preempted; late
completion checks `ctx` and releases unpublished restored owners. Cancellation
cannot undo a write already accepted externally. Close each returned client;
there is no automatic persistence or fallback.

## Budgets, deadlines and retries

Create `NewAttemptBudget(maximum)` and attach it as `Request.Budget` across
clients. Initial origin attempts and internal resends spend it atomically.
Admissions are not refunded, even if no bytes are sent. DNS/setup/proxy
negotiation are separate. Use `TryAdmit()` for attempts outside Phantom only.
Close the budget handle when finished; in-flight requests retain it.

Client/request `Timeouts` has `PoolAdmission`, `Connect`, `ResponseHead`,
`ReadIdle` and `Total`. Use `LimitTimeout(duration)`,
`Timeout{Mode: TimeoutDisabled}`, or default `TimeoutInherit`. Request fields
inherit the client; client limits start disabled. `Connect` includes setup,
`ResponseHead` includes upload and `Total` includes body reads. Total zero
rejects before sending; other zero phase timers can race ready work.
The older `Timeout` field uses milliseconds with a one-millisecond minimum;
do not combine it with explicit `Timeouts.Total`.

`*Error` exposes redacted `Kind`, protocol and timeout phase when known.
Messages omit URLs, credentials and native source chains. Responses retain
`EffectiveURL`, `RedirectsFollowed` and `ConnectionSetupRetries`; the last
counter covers caller-enabled setup retries only.

`Config.RedirectPolicy` and `RetryPolicy` default to disabled. Set
`RedirectPolicy{MaximumHops: 5}` to follow redirects. Add
`CredentialHeaders: []string{"x-api-key"}` to strip custom secrets permanently
when a redirect changes origin. Standard credentials are always stripped.
Set `Callback` to return `RedirectFollow`, `RedirectStop` (the unread response),
or `RedirectReject`. Callbacks run in your calling goroutine, or the source's
hook goroutine for `EventSource`, and must honor cancellation. Errors retain
their cause through `errors.Is` and `errors.As`. `EventSourceOptions.RedirectPolicy`
replaces the client policy for each GET; an explicit zero disables redirects.
Use `NetworkOptions{PublicOnly: true}` to admit only public IPs for new direct
connections. Proxies and custom streams are unsupported; live pools stay usable.
Use `StatusRetry` or
`ConnectionRetry` for bounded retries, with optional capped backoff, jitter and
`Retry-After`. Request pointers inherit when nil and replace the whole policy
otherwise. `Request.RedirectHistoryLimit` retains selected hops and their URLs.
All attempts share the total deadline and budget. See [policy types](policy.go)
and [retry settings](retry.go) for fields and replay rules.

## Edit profiles

`NewCatalogProfile(identifier, context)` and `ImportProfileJSON(document)` create
immutable settings. Choose exactly one of `Config.Profile` and `ProfileSettings`.
Close profile owners when finished; existing clients retain their settings.

Use `settings.Describe()` for an editable `map[string]any`, edit it, then
`json.Marshal` and `ImportProfileJSON` to validate the result. Numbers use
`json.Number` to preserve large integers. `ExportJSON()` returns complete bytes
within a separate 16 MiB document limit. Documents can contain literal headers;
import errors expose redacted `Kind` and `Field`. Imports have no catalog identity.
`Context: "profile"` selects an attached default template; `raw` omits it.
Version-2 imports also retain named contexts for `Request.Context`.
Named client defaults still require catalog ownership.

`ImportJA3Profile`, `ImportAkamaiProfile`, `ImportJA4Profile`,
`ImportClientHelloProfile` and `ImportQUICTransportProfile` require a base
`*Profile`. Results contain `Profile`, `ObservedFields` and `SupplementedFields`;
close the returned profile owner. JA3/JA4 take raw descriptions, not hashes.
JA4 requires `JA4Sorted` or `JA4Original`. ClientHello bytes include the
four-byte handshake header without TLS records; QUIC bytes are extension 57's
payload. Missing settings come from the explicit base.

## Fork session state

`worker, err := client.Fork(phantom.SessionSharing{Cookies: true, DNS: true})`
creates independent pools sharing selected live state. Close each client.
Selectors are `Cookies`, `DNS`, `ClientHints`, `Discovery` and `Tickets`; the
zero value shares nothing. Selected changes, expiry and clears are shared;
other state starts empty. Sharing does not enable disabled features. Profile,
routes, trust and timeouts are retained; admission and shutdown are independent.
Shared tickets remain single-use. Forks use ordinary client capacity. Go cannot
fork a released owner after successful shutdown.

## Transfer limits and counters

Create `NewTransferControl(TransferLimits{UploadBytes: &maximum})`, check its
error, and attach the owner with `Request.TransferControl`. Close the owner
when finished; already attached requests retain their policy. Share it across
requests or clients for one allowance. `Snapshot` returns coherent counters.
Unset fields are unlimited. Rates are positive body bytes per second.
Download caps count encoded data; decoded counters can include the body's
unread buffer. Headers and transport overhead are excluded. Cancellation
retains paced reservations and their gaps in the shared schedule.

## WebSockets

Use `client.WebSocket(ctx, url, WebSocketOptions{})`, then `Read`, `Write`,
`Close` and `Abort`. The opening context bounds setup. Each later operation
takes its own context. One reader and one writer can run concurrently.
Cancellation after admission aborts that socket, preserving sibling streams.
Keep reading to flush automatic Pong and Close replies.

Empty `Protocol` follows the profile; `h1`, `h2` and `h3` select an exact
protocol. `Handshake()` returns ordered headers, the selected subprotocol and
negotiated compression. `WebSocketHandshakeError.Response` owns a rejected
opening's body: read or close it. `Close` sends a Close frame; read the peer's
reply to finish, or use `Abort` to release immediately.

`WebSocketOptions` controls opening fields, limits, compression and setup
retries. Client route, trust, cookies and destination policy apply. Ordinary
HTTP templates, retry policies and caller attempt budgets do not apply.

`WebSocketOptions.Proxy` overrides the route for one opening. Nil inherits the
client route; a pointer to `""` selects direct routing. `ProxyCredentials` belongs
to that explicit proxy. Other openings keep the client default. Route overrides
require a matching native payload; older libraries return
`native_websocket_route_unavailable` before sending.

## Capacity and feature limits

Set `Config.Pool` to a `PoolOptions` value for per-origin active/pending bounds,
H2/H3 connection counts and retained pool entries. Nil fields preserve defaults;
count pointers must be positive. `NegotiatedSetupWaitLimit` is a duration pointer
(nil waits for the existing handshake; zero permits a competing connection).
These core limits are separate from the binding capacities below.

Process-wide limits are 64 each for clients, budgets and transfer controls.
Pending requests, open responses and WebSockets share 64 response slots.
An opening reserves its slot before sending; close or finish owners to admit
more requests.
Ordinary operations, body reads and shutdowns each have 64 separate slots, so
pending requests cannot prevent an existing response from being read.
Exhaustion returns a typed error without waiting. Byte uploads allow 8 MiB each
and 16 MiB total in native buffers until responses close. Metadata limits are
64 KiB per command, 256 response fields/32 KiB and 256 KiB per reply.

WebSocket reads and writes each have 64 separate operation slots. Idle reads
do not reserve message-sized buffers. Native sends and retained message results
share a 128 MiB allowance. Core framing buffers are separate and bounded by
each socket's limits; messages can be up to 64 MiB.

## Next

See the [library guides](../../crates/phantom/src/docs/overview.md) for the
underlying protocols and profiles.
