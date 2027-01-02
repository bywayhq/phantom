# Making requests and handling responses

Use the [`Client`](crate::Client) from [Getting started](crate::guide::getting_started)
for the examples below. Keep it for later requests so they can share connections.

## Add query parameters and headers

[`query_pairs`](crate::RequestBuilder::query_pairs) encodes names and values and
appends them to the URL's query. Repeated names keep their order.
[`ClientBuilder::base_url`](crate::ClientBuilder::base_url) enables relative URLs:
`https://example.com/api/` plus `users` gives `/api/users`; `/users` starts at the
origin root. Absolute URLs override the base, so it is not an origin restriction.

```no_run
# async fn example(client: &phantom::Client) -> Result<(), Box<dyn std::error::Error>> {
use phantom::{RequestHeader, ResponseExt};

let response = client
    .get("https://example.com/search")?
    .query_pairs([("q", "rust http"), ("tag", "client"), ("tag", "async")])?
    .header(RequestHeader::new("accept", "application/json"))
    .send()
    .await?;
let response = response.bytes().await?;
println!("{}: {} bytes", response.status(), response.body().len());
# Ok(())
# }
```

Without a request template, ordinary headers keep the order you add them.
Caller cookies follow the profile's per-protocol cookie placement.
Supply application headers here;
use [Browser profiles](crate::guide::browser_profiles) for browser templates and
client hints. Phantom derives `Host` from the URL, so do not add it yourself.

To reuse a saved HTTP/1.1 request, call
[`Client::request_from_http1`](crate::Client::request_from_http1) with its absolute
destination and a byte limit. It checks the target, `Host` and body framing,
then returns the same request builder. Templates and cookie placement still
apply; this imports a request rather than replaying its original wire bytes.

## Send a body

Use [`Client::request`](crate::Client::request) to select a method other than GET.
The form helper encodes ordered pairs:

```no_run
# async fn example(client: &phantom::Client) -> Result<(), Box<dyn std::error::Error>> {
use phantom::{Method, ResponseExt};

let response = client
    .request(Method::POST, "https://example.com/messages")?
    .form([("name", "Ada"), ("topic", "Rust")])?
    .send()
    .await?;
let response = response.bytes().await?;
println!("{}", response.status());
# Ok(())
# }
```

With the `json` feature, use [`RequestBuilder::json`](crate::RequestBuilder::json)
for values implementing `serde::Serialize`. Both helpers supply `Content-Type`
in the template's slot, or after existing caller headers when there is no slot.
An existing content type must match.

[`RequestBuilder::multipart`](crate::RequestBuilder::multipart) encodes form
parts. It draws a boundary in the format of the client's browser, so it needs a
profile from the catalog:

```no_run
# async fn example(client: &phantom::Client) -> Result<(), Box<dyn std::error::Error>> {
use phantom::{Method, MultipartPart};

let response = client
    .request(Method::POST, "https://example.com/upload")?
    .multipart([
        MultipartPart::text("label", "report")?,
        MultipartPart::bytes("file", b"a,b\n1,2\n")?.with_filename("report.csv")?,
    ])?
    .send()
    .await?;
println!("{}", response.status());
# Ok(())
# }
```

These three helpers limit the encoded body to 16 MiB
([`DEFAULT_REQUEST_BODY_LIMIT`](crate::DEFAULT_REQUEST_BODY_LIMIT)). For a
larger body or your own boundary, use
[`PreparedRequestBody`](crate::PreparedRequestBody) with your limit and
[`prepared_body`](crate::RequestBuilder::prepared_body), which also sends the
content type.

For existing bytes, use [`RequestBuilder::body`](crate::RequestBuilder::body) and
set their content type yourself. To upload files without collecting them, use
[`StreamingMultipartBody`](crate::StreamingMultipartBody) and
[`RequestBuilder::multipart_body`](crate::RequestBuilder::multipart_body).
Supply a boundary, such as one from
[`Client::multipart_boundary`](crate::Client::multipart_boundary), and an
encoded-byte limit. The body streams readers in order and cannot be resent.
For other streaming bodies, use
[`RequestBuilder::streaming_body`](crate::RequestBuilder::streaming_body).

## Check the status

A completed request can return `404` or `500`. These are HTTP responses, so
[`send`](crate::RequestBuilder::send) returns them as `Ok(response)`. A connection
failure, timeout, or unsupported route returns a [`RequestError`](crate::RequestError).

Inspect `response.status()` and `response.headers()` before consuming the body.
To treat 4xx and 5xx responses as errors, call
[`error_for_status`](crate::ResponseExt::error_for_status). Its
[`StatusError`](crate::StatusError) retains the unread response, so you can
recover it with `into_response()` and read the error body.

## Read bytes, text, or JSON

Import [`ResponseExt`](crate::ResponseExt) to read a response.
[`bytes`](crate::ResponseExt::bytes) collects the body and keeps the status,
headers, and other metadata. [`text`](crate::ResponseExt::text) does the same
and requires valid UTF-8; it does not select a charset from headers. Enable
`charset` and use `text_with_charset` for declared charsets and Unicode
byte-order marks.

```no_run
# async fn example(client: &phantom::Client) -> Result<(), Box<dyn std::error::Error>> {
use phantom::ResponseExt;

let response = client
    .get("https://example.com/")?
    .send().await?
    .error_for_status()?
    .text().await?;
println!("{}", response.body());
# Ok(())
# }
```

### Body limit

No reading method is unbounded. Each collects at most 16 MiB
([`DEFAULT_RESPONSE_BODY_LIMIT`](crate::DEFAULT_RESPONSE_BODY_LIMIT)) of decoded
body. Change it for the client with
[`ClientBuilder::response_body_limit`](crate::ClientBuilder::response_body_limit),
or for one request:

```no_run
# async fn example(client: &phantom::Client) -> Result<(), Box<dyn std::error::Error>> {
use phantom::ResponseExt;

let response = client
    .get("https://example.com/download")?
    .response_body_limit(64 << 20)
    .send().await?
    .bytes().await?;
println!("{} bytes", response.body().len());
# Ok(())
# }
```

A larger body fails with
[`ResponseReadErrorKind::BodyLimit`](crate::ResponseReadErrorKind::BodyLimit);
the message names the limit.

Enable `json` in your dependency to read a typed response:

```toml
phantom = { package = "phantom-http", version = "0.8", features = ["json"] }
```

For an endpoint that accepts and returns a JSON array of strings:

```no_run
# #[cfg(feature = "json")]
# async fn example(client: &phantom::Client) -> Result<(), Box<dyn std::error::Error>> {
use phantom::{Method, ResponseExt};

let response = client
    .request(Method::POST, "https://example.com/names")?
    .json(&["Ada", "Grace"])?
    .send().await?;
let response = response.error_for_status()?.json::<Vec<String>>().await?;
println!("{} names", response.body().len());
# Ok(())
# }
```

Choose an output type that implements `serde::de::DeserializeOwned`; add `serde` with its
`derive` feature to your own dependencies when defining a response struct.
The body limit bounds the JSON input, not allocations made by deserialization.
Body, UTF-8, and JSON failures return a [`ResponseReadError`](crate::ResponseReadError)
with the original response metadata. Read errors can occur after headers arrive.

Enable `xml` and use `xml` on [`ResponseExt`](crate::ResponseExt) for typed UTF-8 XML.
It accepts one document, rejects DOCTYPE declarations, and limits nesting to
128 levels. The XML declaration must name UTF-8 if it names an encoding.
The input cap does not bound deserializer allocations. Parsing is synchronous
after the bounded body read; cancellation cannot interrupt that parsing.

Response bodies are decoded by default. When the request advertises `gzip`,
`deflate`, `br` or `zstd` with `Accept-Encoding`, as browser templates do, and
the response uses one, the reading methods return the decoded bytes. Phantom
never adds or changes `Accept-Encoding`. A coding the request did not advertise
is returned as received. The reading methods count decoded bytes against the
response body limit; streaming reads have no total cap.

Use [`ContentDecoding::none`](crate::ContentDecoding::none) for the wire bytes,
on [`ClientBuilder::content_decoding`](crate::ClientBuilder::content_decoding)
or one request. [`ContentDecoding::advertised`](crate::ContentDecoding::advertised)
sets its own cap and fails on a coding it cannot decode.

## Stream a response

For a large download, process data frames as they arrive. Add
`http-body-util = "0.1"` to your dependencies for its `BodyExt` extension trait.
This example processes data frames without collecting the entire response and stops if
the data exceeds 8 MiB:

```no_run
# async fn example(client: &phantom::Client) -> Result<(), Box<dyn std::error::Error>> {
use http_body_util::BodyExt;

use phantom::ResponseExt;

let response = client
    .get("https://example.com/download")?.protocol(phantom::HttpProtocol::Http2)
    .send().await?;
let mut body = response.error_for_status()?.into_body();
let mut remaining = 8 * 1024 * 1024;
while let Some(frame) = body.frame().await {
    if let Ok(data) = frame?.into_data() {
        if data.len() > remaining {
            return Err("download exceeded 8 MiB".into());
        }
        remaining -= data.len();
        println!("received {} bytes", data.len());
    }
}
# Ok(())
# }
```

A body is consumed once. After streaming it, you cannot collect or decode it
again. Reading to the end helps connection reuse; stopping early drops the body
and lets the protocol cancel the remaining transfer.

## Custom connections

Use [`ClientBuilder::tcp_connector`](crate::ClientBuilder::tcp_connector) when
an application opens its own streams. On Unix,
[`TcpConnector::unix_socket`](crate::TcpConnector) connects through a socket
path. Keep an ordinary HTTP or HTTPS request URL: its authority and TLS server
name remain unchanged. The connector owns DNS and socket configuration.
Custom connectors support direct HTTP/1.1, HTTP/2 and TLS protocol negotiation.
Proxy routes, HTTP/3 and discovery options cannot use these streams.

## Set policies for your application

Request timeouts are off by default. Set a total deadline when building the
client; it includes attempts, retry delays, and the final body read:

```no_run
use std::time::Duration;
use phantom::{Client, RequestTimeouts};

# fn example() -> Result<(), Box<dyn std::error::Error>> {
let client = Client::browser("chrome-159-windows")?
    .request_timeouts(RequestTimeouts::new().total(Duration::from_secs(30)))
    .build()?;
# let _ = client;
# Ok(())
# }
```

[`RequestTimeouts`](crate::RequestTimeouts) also provides phase limits. A timeout
is a `RequestError` with kind [`Timeout`](crate::RequestErrorKind::Timeout);
[`timeout_phase`](crate::RequestError::timeout_phase) tells you which limit expired.
Use [`RequestBuilder::timeouts`](crate::RequestBuilder::timeouts) for overrides.
Response read helpers wrap a body timeout in `ResponseReadError`; use
[`request_error`](crate::ResponseReadError::request_error) to inspect its
underlying request error and timeout phase.
Dropping a pending send or body-read future cancels that operation; it cannot
undo a request the server already received.

A client follows up to ten redirects by default. Each cross-origin hop drops
`Authorization`, `Cookie`, `Cookie2` and `Proxy-Authorization`. A redirect
from `https://` to `http://` is returned to you unless the policy has
[`allow_https_downgrade`](crate::RedirectPolicy::allow_https_downgrade).
Configure the rest as you need it:

- **Redirects:** [`ClientBuilder::redirect_policy`](crate::ClientBuilder::redirect_policy)
  with [`RedirectPolicy::limited`](crate::RedirectPolicy::limited) sets the
  limit. Override one request with
  [`RequestBuilder::redirect_policy`](crate::RequestBuilder::redirect_policy).
  Use `RedirectPolicy::none()` to inspect a redirect response yourself.
  Register custom secret headers with `RedirectPolicy::credential_headers`;
  they leave caller headers, static trailers and template values or caller
  slots when a hop changes origin.
  [`RedirectPolicy::custom`](crate::RedirectPolicy::custom) lets you follow,
  stop or reject each resolved URL while retaining a hop limit.
  Enable [`RequestBuilder::redirect_history`](crate::RequestBuilder::redirect_history)
  to keep a bounded list of hops in the final response's extensions.
- **Cookies:** enable the `cookies` feature and call `ClientBuilder::cookies()`.
  The jar is shared by requests and client clones.
- **Extra retries:** [`ClientBuilder::retry_policy`](crate::ClientBuilder::retry_policy).
  Read [`RetryPolicy`](crate::RetryPolicy) before retrying operations with side effects;
  some protocol-driven replays can occur even without an extra retry policy.
  Configure capped exponential delays and full jitter on `RetryPolicy` for
  connection-setup retries, or on [`StatusRetry`](crate::StatusRetry) for
  status retries. An honored `Retry-After` sets a minimum wait. Delays remain
  inside the total deadline and existing retry budgets.
- **Shared attempt allowance:** attach the same
  [`HttpAttemptBudget`](crate::HttpAttemptBudget) to requests with
  [`attempt_budget`](crate::RequestBuilder::attempt_budget). Initial attempts,
  redirects and internal resends spend it atomically. Exhaustion returns
  [`AttemptBudgetExhausted`](crate::RequestErrorKind::AttemptBudgetExhausted)
  before another send. An admitted attempt can fail before sending bytes and
  is not refunded. DNS, TLS and proxy setup keep their separate limits.
- **Proxy routes:** follow [Using proxies](crate::guide::proxies).

Use [`ClientBuilder::destination_policy`](crate::ClientBuilder::destination_policy)
to restrict actual IP addresses and ports before new direct TCP or QUIC
connections. Denied candidates are skipped, including on redirects and
discovered alternatives. If none are allowed, the request fails with
`DestinationDenied`. Existing connections remain reusable. Proxies and custom
connectors are unsupported with this policy. Use
[`DestinationPolicy::public_only`](crate::DestinationPolicy::public_only) to
exclude private and special-purpose addresses, or `DestinationPolicy::from_fn`
for your own address and port rules.

## Share and save session state

Cloning a client shares pools, state and shutdown. Use
[`Client::fork`](crate::Client::fork) for independent pools, choosing the state
to share with [`SessionSharing`](crate::SessionSharing).

With `session-snapshot`, [`Client::export_session`](crate::Client::export_session)
saves supported cookies, discovery state and TLS tickets in an encrypted snapshot.
Keep its key separately. [`Client::restore_session`](crate::Client::restore_session)
checks the receiving configuration and returns a client with independent pools.
See those APIs for supported configurations and limits.

For async storage, implement [`SessionStore`](crate::SessionStore), then use
[`Client::save_session`](crate::Client::save_session) and
[`Client::load_session`](crate::Client::load_session) with a name and deadline.
Storage receives encrypted bytes. Loading a missing name returns `None`.
Cancellation cannot undo an external write.

## Observe requests and response heads

Implement [`RequestHooks`](crate::RequestHooks) and pass it to
[`ClientBuilder::request_hooks`](crate::ClientBuilder::request_hooks) or
[`RequestBuilder::request_hooks`](crate::RequestBuilder::request_hooks).
Client callbacks run first, then request callbacks.

For awaited work, implement [`AsyncRequestHooks`](crate::AsyncRequestHooks) and
use `async_request_hooks` instead. Callbacks share the total request deadline.
Their failures retain the original cause.

```
use phantom::{RequestHooks, ResponseHookContext};

struct LogStatus;
impl RequestHooks for LogStatus {
    fn on_response(&self, response: &ResponseHookContext<'_>) {
        println!("{}", response.status());
    }
}
```

Each logical request gets one start callback and a final response-head or
send-error callback. Redirects and retries do not repeat them. Callbacks borrow
metadata and leave bodies with you. Later body errors and cancelled sends have
no terminal callback; use the timeline below to observe those outcomes.
Use [`header_hook`](crate::RequestBuilder::header_hook) to change caller headers.

## Inspect a request timeline

Use [`RequestBuilder::transfer_control`](crate::RequestBuilder::transfer_control)
for shared body-byte caps, upload/download pacing and counters. Its counters
separate reservations, encoded body data and decoded output. They include
resends and exclude headers and transport overhead.

Call [`RequestBuilder::diagnostics`](crate::RequestBuilder::diagnostics) before
`send` to collect a bounded timeline. This API needs no optional feature.
Keep its [`RequestDiagnostics`](crate::RequestDiagnostics) handle to inspect
failures, cancellation, and body completion:

```no_run
# async fn example(client: &phantom::Client) -> Result<(), phantom::RequestError> {
use std::num::NonZeroUsize;

let mut request = client.get("https://example.com/")?.protocol(phantom::HttpProtocol::Http2);
let diagnostics = request.diagnostics(NonZeroUsize::new(128).unwrap());
let response = request.send().await?;
println!("{:?}", diagnostics.snapshot());
response.into_body().collect_with_limit(1 << 20).await?;
println!("{:?}", diagnostics.snapshot());
# Ok(())
# }
```

[`RequestTimeline`](crate::RequestTimeline) reports omitted events when its
capacity is reached. Intervals can overlap; missing phases mean they were not
observed. Body duration includes delays before and between your reads.
See [`RequestTimingPhase`](crate::RequestTimingPhase) for phase meanings and
[`RequestConnection`](crate::RequestConnection) for connection reuse, endpoints,
and TLS details. A [`TlsConnectionState::Pending`](crate::TlsConnectionState::Pending)
value records the state at dispatch; that event does not update after the
handshake. The `EarlyData` outcome records setup returning before handshake
confirmation.
